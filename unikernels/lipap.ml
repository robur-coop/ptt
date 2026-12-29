module Blk = struct
  type t = Mkernel.Block.t

  let pagesize = Mkernel.Block.sector_size
  let read = Mkernel.Block.atomic_read
  let write = Mkernel.Block.atomic_write
end

module Bos = Mfat_bos.Make (Blk)
module RNG = Mirage_crypto_rng.Fortuna
module S = Map.Make (String)
open Utils

let ( let@ ) finally fn = Fun.protect ~finally fn
let ( let* ) = Result.bind
let msgf fmt = Fmt.kstr (fun msg -> `Msg msg) fmt
let msg str = `Msg str
let msg_to_failure = function Ok v -> v | Error (`Msg msg) -> failwith msg
let error_msgf fmt = Fmt.kstr (fun msg -> Error (`Msg msg)) fmt
let _5s = 5_000_000_000
let _1m = 60_000_000_000

let msg_to_log ~msg:head = function
  | Ok v -> v
  | Error (`Msg msg) -> Logs.err (fun m -> m "%s: %s" head msg)

let rng () = Mirage_crypto_rng_mkernel.initialize (module RNG)
let rng = Mkernel.map rng Mkernel.[]

type report = { email: string; failures: (Colombe.Path.t * Facteur.error) list }

type cfg = {
    forward: Ipaddr.t -> bool
  ; clients: Facteur.buffers Cattery.t
  ; signers: Facteur.buffers Cattery.t
  ; dns: Mnet_dns.t
  ; client: Facteur.t
  ; relay: Facteur.t
  ; mutable lists: Mlm.t S.t
  ; bounces: Bounces.t
  ; temp: Blk.t Mfat.t Temp.t
  ; to_arc: Ipaddr.t
  ; to_dkim: Ipaddr.t
  ; admin: (Emile.local option * Colombe.Forward_path.t) option
  ; outgoing: Ptt.resolver
  ; reports: (string * int, report) Hashtbl.t
  ; secret: string
}

let is_us domain info = Colombe.Domain.equal domain info.Ptt.domain
let key name = String.lowercase_ascii name
let find cfg name = S.find_opt name cfg.lists

let is_for_an_existing_mailing_list fp info cfg =
  match fp with
  | Colombe.Forward_path.Forward_path ({ local; domain; rest= [] } as path)
    when is_us domain info ->
      let local = key (Colombe.Path.Encoder.local_to_string local) in
      let fn name _ acc =
        let matches =
          local = name || String.starts_with ~prefix:(name ^ "-") local
        in
        match acc with
        | Some name' when String.length name' >= String.length name -> acc
        | _ -> if matches then Some name else acc
      in
      Option.map (fun name -> (name, path)) (S.fold fn cfg.lists None)
  | _ -> None

let is_admin fp info cfg =
  match (cfg.admin, fp) with
  | None, _ -> None
  | Some (_, rcpt), Colombe.Forward_path.Postmaster -> Some rcpt
  | Some (_, rcpt), Domain domain when is_us domain info -> Some rcpt
  | Some (admin, rcpt), Forward_path { local; domain; rest= [] }
    when is_us domain info ->
      let local = key (Colombe.Path.Encoder.local_to_string local) in
      let is_for admin = key (Mlm.local_to_string admin) = local in
      if local = "postmaster" || Option.fold ~none:false ~some:is_for admin then
        Some rcpt
      else None
  | _ -> None

let is_srs fp info cfg =
  match fp with
  | Colombe.Forward_path.Forward_path ({ domain; rest= []; _ } as path)
    when is_us domain info && Srs.is_srs path -> begin
      let now = Mirage_ptime.now () in
      match Srs.decode ~secret:cfg.secret ~now path with
      | Ok original -> Some (Colombe.Forward_path.Forward_path original)
      | Error (`Msg msg) ->
          Logs.warn (fun m ->
              m "Invalid SRS address %a: %s" Colombe.Path.pp path msg);
          None
    end
  | _ -> None

module Incoming = struct
  let relay ~cfg ~info ~aresults ipaddr outgoing =
    let fn { Mlm.sender= from; recipients; seq } =
      let with_aresults stream =
        let aresults = Flux.Source.list [ aresults ] in
        Flux.Stream.concat (Flux.Stream.from aresults) stream
      in
      let seq = Facteur.of_streams (Seq.map with_aresults seq) in
      Facteur.sendmail cfg.relay ~info (static ipaddr) ~from recipients seq = []
    in
    List.for_all Fun.id (List.map fn outgoing)

  let is_authenticated (dmarc : Dmarc.Verify.info) =
    match dmarc.spf with `Pass _ -> true | _ -> false

  let with_list ~cfg ~info ~from ~dmarc (arc_aresults, aresults) bstr
      (name, rcpt) : verdict =
    match find cfg name with
    | None -> permanent
    | Some lst -> (
        let authenticated = is_authenticated dmarc in
        let secret = cfg.secret in
        match
          Mlm.incoming lst cfg.bounces ~secret ~authenticated ~from ~rcpt bstr
        with
        | Ok (lst, forwards, notifications) ->
            let notified =
              relay ~cfg ~info ~aresults cfg.to_dkim notifications
            in
            if not notified then Mlm.forget_subscription lst ~from;
            let forwarded =
              relay ~cfg ~info ~aresults:arc_aresults cfg.to_arc forwards
            in
            if notified && forwarded then `Ok else temporary
        | Error (`Msg msg) ->
            Logs.err (fun m ->
                m "Error during processing incoming email: %s" msg);
            permanent)

  let forward ~cfg ~info ~from arc_aresults bstr rcpt : verdict =
    let seq = Seq.forever @@ fun () -> Flux.Stream.from (from_bstr bstr) in
    let email = { Mlm.sender= from; recipients= [ rcpt ]; seq } in
    if relay ~cfg ~info ~aresults:arc_aresults cfg.to_arc [ email ] then `Ok
    else temporary

  let srs ~cfg ~info:(sinfo : Ptt.info) = function
    | Some path when not (is_us path.Colombe.Path.domain sinfo) ->
        let now = Mirage_ptime.now () in
        Some (Srs.encode ~secret:cfg.secret ~now sinfo.domain path)
    | from -> from

  let handler ~cfg ~info:(sinfo, info) ~peer m stream : verdict =
    (* Here, we analyse the email (SPF, DKIM and DMARC validation) and then let
       our [Mlm] module handle the email according to the mailing lists. In all
       cases, an {ARC-,}Authentication-Results header is added.

       The mailing list logic may need to send emails to our ARC signer (this is
       the case when acting as a relay) or to our DKIM signer (when the mailing
       list wants to create and send a new email). More generally, incoming
       emails are only intended for our local network.

       The email is accepted only if our signers accepted what we want to send.
    *)
    Logs.debug (fun m -> m "Analyze incoming emails from Internet");
    let from = fst m.Ptt.from in
    let forwards, lists =
      let fn (fp, _) =
        match (is_admin fp sinfo cfg, is_srs fp sinfo cfg) with
        | Some admin, _ -> Some (Either.Left (srs ~cfg ~info:sinfo from, admin))
        | None, Some original -> Some (Either.Left (None, original))
        | None, None ->
            Option.map Either.right
              (is_for_an_existing_mailing_list fp sinfo cfg)
      in
      List.partition_map Fun.id (List.filter_map fn m.Ptt.recipients)
    in
    if forwards = [] && lists = [] then permanent
    else
      let into =
        let open Flux.Sink.Syntax in
        let+ bstr = to_bstr
        and+ dmarc = dmarc ~ctx:(spf ~peer m) cfg.dns
        and+ hdrs = headers in
        (bstr, hdrs, dmarc)
      in
      match Flux.Stream.into into stream with
      | _, _, Error (`Unexpected_response _ as err) ->
          Logs.err (fun m -> m "DMARC error: %a" pp_error err);
          temporary
      | _, _, Error err ->
          Logs.err (fun m -> m "DMARC error: %a" pp_error err);
          permanent
      | _, Error err, _ ->
          Logs.err (fun m -> m "Invalid incoming email: %a" pp_error err);
          permanent
      | _, _, Ok dmarc when is_forged dmarc ->
          Logs.warn (fun m ->
              m "%a: %a is probably forged" Ipaddr.pp peer
                Colombe.Reverse_path.pp from);
          permanent
      | bstr, Ok hdrs, Ok dmarc -> begin
          let receiver = receiver ~info:sinfo in
          let new_line = "\r\n" in
          let to_string encoder = Prettym.to_string ~new_line encoder dmarc in
          let arc_aresults =
            let uid = succ (last_arc_set hdrs) in
            to_string (Arc.Encoder.stamp_results ~receiver ~uid)
          in
          let aresults = (arc_aresults, to_string (aresults ~receiver)) in
          let fn = with_list ~cfg ~info ~from ~dmarc aresults bstr in
          let lists = List.map fn lists in
          let fn (from, rcpt) =
            forward ~cfg ~info ~from arc_aresults bstr rcpt
          in
          let forwards = List.map fn forwards in
          let verdicts = lists @ forwards in
          match List.find_opt (( = ) temporary) verdicts with
          | Some verdict -> verdict
          | None -> if List.mem `Ok verdicts then `Ok else permanent
        end
end

module Undelivered = struct
  let send ~cfg ~info:(sinfo, info) to_ report =
    let from = Some (Report.daemon sinfo.Ptt.domain) in
    let rcpts = List.map (fun v -> Colombe.Forward_path.Forward_path v) to_ in
    let seq = Facteur.of_string report in
    match
      Facteur.sendmail cfg.relay ~info (static cfg.to_dkim) ~from rcpts seq
    with
    | [] -> ()
    | _ -> Logs.err (fun m -> m "Impossible to send a report")

  let administrators ~cfg name =
    match (cfg.admin, Option.bind name (find cfg)) with
    | Some (_, Colombe.Forward_path.Forward_path admin), _ -> [ admin ]
    | _, Some lst -> Mlm.moderators lst
    | _, None -> []

  let report ~cfg ~info ?name failures email =
    match administrators ~cfg name with
    | [] -> ()
    | to_ when failures <> [] ->
        send ~cfg ~info to_ (Report.craft ~info:(fst info) ~to_ failures email)
    | _ -> ()

  let is_report ~info:(sinfo, _) = function
    | Some from -> Colombe.Path.equal from (Report.daemon sinfo.Ptt.domain)
    | None -> false

  let single ~cfg ~info ~from ?name (rcpt, err) email =
    if is_report ~info from then
      Option.iter (send ~cfg ~info [ rcpt ]) (Report.shorten email)
    else report ~cfg ~info ?name [ (rcpt, err) ] email

  let give_up ~cfg ~info ~counter ~from rcpt err email =
    let fp = Colombe.Forward_path.Forward_path from in
    let local = Colombe.Path.Encoder.local_to_string from.local in
    let is_a_post name = not (String.equal (key local) (key name)) in
    match is_for_an_existing_mailing_list fp (fst info) cfg with
    | Some (name, _) when is_a_post name ->
        let key = (name, counter) in
        let report =
          match Hashtbl.find_opt cfg.reports key with
          | Some t -> { t with failures= (rcpt, err) :: t.failures }
          | None -> { email; failures= [ (rcpt, err) ] }
        in
        Hashtbl.replace cfg.reports key report
    | list ->
        let name = Option.map fst list in
        single ~cfg ~info ~from:(Some from) ?name (rcpt, err) email

  let rec daemon ~cfg ~info =
    Mkernel.sleep _1m;
    let reports = Hashtbl.fold (fun k v acc -> (k, v) :: acc) cfg.reports [] in
    Hashtbl.reset cfg.reports;
    let fn ((name, _), { email; failures }) =
      try report ~cfg ~info ~name failures email with
      | Miou.Cancelled as exn -> raise exn
      | exn ->
          Logs.err (fun m ->
              m "Impossible to send a report: %s" (Printexc.to_string exn))
    in
    List.iter fn reports; daemon ~cfg ~info
end

module Outgoing = struct
  let broadcast ~cfg ~info ~counter txs email =
    let shared = Facteur.of_string email in
    let results = Facteur.broadcast cfg.client ~info cfg.outgoing txs shared in
    let fn (from, fp, result) =
      match (result, from, fp) with
      | Error err, Some from, Colombe.Forward_path.Forward_path rcpt
        when Facteur.is_temporary err ->
          Logs.warn (fun m -> m "%a will be retried later" Colombe.Path.pp rcpt);
          Temp.add_new_failure cfg.temp ~counter ~from rcpt email;
          None
      | Error err, _, Forward_path rcpt -> Some (rcpt, Error err)
      | Ok (), _, Forward_path rcpt -> Some (rcpt, Ok ())
      | _ -> None
    in
    List.filter_map fn results

  let failure = function
    | rcpt, Error err -> Some (rcpt, err)
    | _, Ok () -> None

  let to_list ~cfg ~info ~from email (name, rcpt) =
    let outgoing = Mlm.outgoing ~secret:cfg.secret ~from ~rcpt in
    match Option.map outgoing (find cfg name) with
    | None -> ()
    | Some (Error (`Msg msg)) ->
        Logs.err (fun m ->
            m "Error during processing incoming email (local network): %s" msg)
    | Some (Ok (_, counter, txs)) ->
        let fn { Mlm.sender; recipient } = (sender, recipient) in
        let txs = List.map fn txs in
        let results = broadcast ~cfg ~info:(snd info) ~counter txs email in
        let failures = List.filter_map failure results in
        let fn = function
          | rcpt, Error _ -> Bounces.failure_for cfg.bounces ~counter rcpt
          | rcpt, Ok () ->
              Bounces.success_for cfg.bounces ~counter rcpt;
              None
        in
        begin match (List.filter_map fn results, find cfg name) with
        | [], _ | _, None -> ()
        | to_delete, Some lst ->
            Mlm.save (List.fold_left Mlm.remove_subscriber lst to_delete)
        end;
        Undelivered.report ~cfg ~info ~name failures email

  let deliver ~cfg ~info:((sinfo, _) as info) m email =
    let from = fst m.Ptt.from in
    let lists, rcpts =
      let fn (fp, _) =
        match is_for_an_existing_mailing_list fp sinfo cfg with
        | Some list -> Either.Left list
        | None -> Either.Right (from, fp)
      in
      List.partition_map fn m.Ptt.recipients
    in
    let is_remote = function
      | _, Colombe.Forward_path.Forward_path { domain; _ }
        when not (is_us domain sinfo) ->
          true
      | _, fp ->
          Logs.err (fun m ->
              m "Unknown recipient %a" Colombe.Forward_path.pp fp);
          false
    in
    List.iter (to_list ~cfg ~info ~from email) lists;
    let rcpts = List.filter is_remote rcpts in
    let results = broadcast ~cfg ~info:(snd info) ~counter:0 rcpts email in
    let name =
      let fn from = Colombe.Forward_path.Forward_path from in
      let fn from = is_for_an_existing_mailing_list (fn from) sinfo cfg in
      Option.map fst (Option.bind from fn)
    in
    let fn failure = Undelivered.single ~cfg ~info ~from ?name failure email in
    List.iter fn (List.filter_map failure results)
end

let handler ~cfg ~info:((sinfo, _) as info) fd =
  let _, ((peer, _) as addr) = Mnet.TCP.peers fd in
  let from_signer = cfg.forward peer in
  let receive (encoder, decoder, queue) (ic, oc) q =
    let encoder = Fun.const encoder
    and decoder = Fun.const decoder
    and queue = Fun.const queue
    and flow = Msendmail.flow_of_fd fd in
    let resolver = static cfg.to_arc in
    (* NOTE(dinosaure): Our signers add few fields (like DKIM-Signature) to
       emails that we already accepted. *)
    let size = sinfo.Ptt.size + if from_signer then 0x10000 else 0 in
    let info = { sinfo with Ptt.size } in
    Ptt.Relay.handler ~encoder ~decoder ~queue ~info resolver flow (ic, oc) q
    |> Result.map_error (Fmt.str "%a" Ptt.Relay.pp_error)
  in
  if from_signer then begin
    (* NOTE(dinosaure): here, we retrieve first the email from the signer and,
       only then, we try to deliver it (via [Outgoing.deliver]). If we try to
       deliver the email (at the same time) when we receive it from our signer,
       we can _lag_ our signer because it is _plumbed_ directly to how we
       deliver the incoming email to Internet. The goal is to protect our
       signer when we retrieve its email regardless the real destination (and
       if we can send or not to the real destination). *)
    let emails = Queue.create () in
    let handler m stream =
      let email = Flux.Stream.into to_string stream in
      Queue.push (m, email) emails;
      `Ok
    in
    serve ~pool:cfg.signers ~peer:addr receive handler;
    Mnet.TCP.close fd;
    Queue.iter (fun (m, email) -> Outgoing.deliver ~cfg ~info m email) emails
  end
  else begin
    serve ~pool:cfg.clients ~peer:addr receive
      (Incoming.handler ~cfg ~info ~peer);
    Mnet.TCP.close fd
  end

let rec clean_up orphans =
  match Miou.care orphans with
  | Some None | None -> ()
  | Some (Some prm) ->
      let _ = Miou.await prm in
      clean_up orphans

let expired certs =
  let fn than cert =
    let _, not_after = X509.Certificate.validity cert in
    if Ptime.is_earlier not_after ~than then not_after else than
  in
  let now = Mirage_ptime.now () in
  let not_after = List.fold_left fn now certs in
  Ptime.is_earlier not_after ~than:now

let not_expired = Fun.negate expired

let certificate tcp ~hostname ~key_seed = function
  | `Self_signed ->
      let seed = Base64.encode_string ~pad:true key_seed in
      let* cert, key, _ = CA.make (Domain_name.to_string hostname) ~seed in
      Ok ([ cert ], key)
  | `Dns (dns_key, (dns_ip, dns_port)) ->
      let result =
        Cert.retrieve_certificate tcp dns_key ~hostname ~key_seed dns_ip
          dns_port
      in
      begin match result with
      | Ok _ as value -> value
      | Error err ->
          error_msgf "Impossible to retrieve TLS certificate: %a" Cert.pp_error
            err
      end

let server ~cfg ~info tcp ~hostname ~key_seed mode =
  (* This code is primarily used to request and obtain a TLS certificate from
     our primary DNS server. It manages the certificate’s expiry. Client
     management is never interrupted, even during a renegotiation. We allow five
     seconds before the certificate actually expires to initiate the new
     renegotiation. *)
  let listen = Mnet.TCP.listen tcp 25 in
  let mutex = Miou.Mutex.create () in
  let condition = Miou.Condition.create () in
  let shared = Queue.create () in
  let kind = Mnet.TCP.Direct in
  let rec filler () =
    let fd = Mnet.TCP.accept ~kind tcp listen in
    let () =
      Miou.Mutex.protect mutex @@ fun () ->
      Queue.push fd shared;
      Miou.Condition.signal condition
    in
    filler ()
  in
  let rec go orphans =
    match certificate tcp ~hostname ~key_seed mode with
    | Error (`Msg msg) -> Fmt.failwith "%s" msg
    | Ok (certs, key) ->
        let not_after = snd (X509.Certificate.validity (List.hd certs)) in
        Logs.info (fun m ->
            m "Certificate retrieved, valid until %a" Ptime.pp not_after);
        let tls = Tls.Config.server ~certificates:(`Single (certs, key)) () in
        let tls = Result.get_ok tls in
        let info = ({ (fst info) with Ptt.tls= Some tls }, snd info) in
        let handler = handler ~cfg ~info in
        let server = Miou.async @@ fun () -> filler () in
        let signal =
          Miou.async @@ fun () ->
          begin match Ptime.sub_span not_after (Ptime.Span.of_int_s 5) with
          | Some at -> Mkernel.wakeup ~at
          | None -> ()
          end;
          Miou.Mutex.protect mutex @@ fun () -> Miou.Condition.signal condition
        in
        let rec until_expiration orphans =
          clean_up orphans;
          let state =
            Miou.Mutex.protect mutex @@ fun () ->
            while Queue.is_empty shared && not_expired certs do
              Miou.Condition.wait condition mutex
            done;
            if expired certs then `Expired
            else begin
              let fds = List.of_seq (Queue.to_seq shared) in
              Queue.clear shared; `Clients fds
            end
          in
          match state with
          | `Expired ->
              Logs.info (fun m -> m "Certificate expiring, renewing...");
              Miou.await_exn signal;
              Miou.cancel server
          | `Clients fds ->
              let handler fd =
                try handler fd
                with exn ->
                  let _, (peer, port) = Mnet.TCP.peers fd in
                  Logs.err (fun m ->
                      m "%a:%d: %s" Ipaddr.pp peer port (Printexc.to_string exn));
                  Mnet.TCP.close fd
              in
              let fn fd =
                let _, (peer, port) = Mnet.TCP.peers fd in
                Logs.debug (fun m ->
                    m "Got a new connection from %a:%d" Ipaddr.pp peer port);
                ignore (Miou.async ~orphans @@ fun () -> handler fd)
              in
              List.iter fn fds; until_expiration orphans
        in
        until_expiration orphans; go orphans
  in
  go (Miou.orphans ())

let fat ~name =
  let fn blk () =
    let v = Bos.create blk in
    let v = Result.map_error (fun (`Msg msg) -> msg) v in
    Result.error_to_failure v
  in
  Mkernel.map fn [ Mkernel.block name ]

let update fs filepath json t =
  let str = Jsont_bytesrw.encode_string (Lazy.force json) t in
  let* str = Result.map_error msg str in
  let* () = Bos.File.delete fs ~must_exist:false filepath in
  Bos.File.write fs filepath str

let lists ~cfg ~info fs =
  let* entries = Bos.Dir.contents fs (Fpath.v "lists") in
  Logs.debug (fun m -> m "%d possible mailing lists" (List.length entries));
  let fn acc path =
    if Fpath.is_dir_path path then acc
    else
      let name = Fpath.basename (Fpath.rem_ext path) in
      let result =
        let* name = Mlm.local_of_string name in
        let name = Colombe_emile.of_local name in
        let* contents = Bos.File.read fs path in
        let rec json = lazy (Mlm.json ~store ~domain:info.Ptt.domain name)
        and store t =
          update fs path json t |> msg_to_log ~msg:"lists";
          cfg.lists <- S.add (key (Mlm.name t)) t cfg.lists
        in
        let json = Lazy.force json in
        Jsont_bytesrw.decode_string json contents |> Result.map_error msg
      in
      begin match result with
      | Ok t ->
          Logs.debug (fun m -> m "Add %s as a mailing list" name);
          S.add (key name) t acc
      | Error (`Msg msg) ->
          Logs.warn (fun m -> m "Invalid mailing list %s: %s" name msg);
          acc
      end
  in
  let m = List.fold_left fn S.empty entries in
  Ok m

let bounces_json = Fpath.v "bounces.json"

let bounces fs =
  let rec json = lazy (Bounces.json ~store ())
  and store t = update fs bounces_json json t |> msg_to_log ~msg:"bounces" in
  let* exists = Bos.exists fs bounces_json in
  if exists then
    let* contents = Bos.File.read fs bounces_json in
    let json = Lazy.force json in
    Jsont_bytesrw.decode_string json contents |> Result.map_error msg
  else Ok (Bounces.create ~store ())

let srs_key = Fpath.v "srs.key"

let secret fs =
  let* exists = Bos.exists fs srs_key in
  if exists then Bos.File.read fs srs_key
  else
    let secret = Mirage_crypto_rng.generate 32 in
    let* () = Bos.File.write fs srs_key secret in
    Ok secret

let temp_json = Fpath.v "temp.json"

let temp ~info client resolver fs bounces =
  let to_path (local, (domain : Mrmime.MessageID.domain)) =
    let domain = (domain :> Emile.domain) in
    let mailbox = { Emile.name= None; local; domain= (domain, []) } in
    Fpath.(v "tmp" / Emile.to_string mailbox)
  in
  let add fs msgID v = Bos.File.write fs (to_path msgID) v |> msg_to_failure in
  let rem fs msgID = Bos.File.delete fs (to_path msgID) |> msg_to_failure in
  let get fs msgID = Bos.File.read fs (to_path msgID) |> msg_to_failure in
  let action = { Temp.get; rem; add } in
  let rec json = lazy (Temp.json ~info ~store client resolver fs action bounces)
  and store t = update fs temp_json json t |> msg_to_log ~msg:"temp" in
  let* _ = Bos.Dir.create fs ~path:true (Fpath.v "tmp") in
  let* exists = Bos.exists fs temp_json in
  if exists then
    let* contents = Bos.File.read fs temp_json in
    let json = Lazy.force json in
    Jsont_bytesrw.decode_string json contents |> Result.map_error msg
  else Ok (Temp.create ~info ~store client resolver fs action bounces)

let run _ stack info nameservers forward_granted_for to_arc to_dkim cert admin
    forward_to =
  let hostname, mode, key_seed = cert in
  let devices =
    let open Mkernel in
    [ rng; stack; fat ~name:"lipap" ]
  in
  Mkernel.run devices @@ fun rng (stack, tcp, udp) fs () ->
  let@ () = fun () -> Mirage_crypto_rng_mkernel.kill rng in
  let@ () = fun () -> Mnet.kill stack in
  let hed, he = Mnet_happy_eyeballs.create tcp in
  let@ () = fun () -> Mnet_happy_eyeballs.kill hed in
  let stack = Mnet_dns.Transport.stack udp he in
  let dns = Mnet_dns.create ~nameservers stack in
  let t = Mnet_dns.transport dns in
  let@ () = fun () -> Mnet_dns.Transport.kill t in
  let sinfo = fst info in
  let pool size =
    Cattery.create size @@ fun () ->
    let encoder = Bytes.create 4096 in
    let decoder = Bytes.create 4096 in
    let queue = Ke.Rke.create Bigarray.char ~capacity:0x1000 in
    (encoder, decoder, queue)
  in
  let clients = pool 16 and signers = pool 8 in
  let pause = Facteur.Pause.create () in
  let client = { Facteur.he; pool= pool 64; pause= Some pause }
  and relay = { Facteur.he; pool= pool 16; pause= None } in
  let forward ipaddr =
    let fn = Ipaddr.Prefix.mem ipaddr in
    List.exists fn forward_granted_for
  in
  let outgoing =
    match forward_to with
    | Some ipaddr -> static ipaddr
    | None -> resolver_from_dns dns
  in
  let bounces = bounces fs |> msg_to_failure in
  let secret = secret fs |> msg_to_failure in
  let temp = temp ~info:(snd info) client outgoing fs bounces in
  let temp = msg_to_failure temp in
  let cfg =
    {
      forward
    ; clients
    ; signers
    ; dns
    ; client
    ; relay
    ; lists= S.empty
    ; bounces
    ; temp
    ; to_arc
    ; to_dkim
    ; admin
    ; outgoing
    ; reports= Hashtbl.create 0x7ff
    ; secret
    }
  in
  (* NOTE(dinosaure): we must create a [cfg] with an empty [lists]. It's a
     mutable. Then we use this mutable to update [cfg.lists] when we use
     [Mlm.save] (and call the [store] function which saves the state of the list
     into our file system but also set [cfg.lists]). Finally, we set [cfg.lists]
     with all the lists we retrieved.

     The pattern is a bit unusual but really helpful when it's about the state
     of our list and how we persistently save/keep it regardless the file system
     and our mutable [cfg.lists] value. *)
  let lists =
    match lists ~cfg ~info:sinfo fs with
    | Ok value -> value
    | Error (`Msg msg) ->
        Logs.err (fun m -> m "Impossible to read our state: %s" msg);
        S.empty
  in
  cfg.lists <- lists;
  let tempd =
    let give_up = Undelivered.give_up ~cfg ~info in
    Miou.async @@ fun () -> Temp.daemon ~give_up temp
  in
  let@ () = fun () -> Miou.cancel tempd in
  let reportsd = Miou.async @@ fun () -> Undelivered.daemon ~cfg ~info in
  let@ () = fun () -> Miou.cancel reportsd in
  server ~cfg ~info tcp ~hostname ~key_seed mode

open Cmdliner

let destination =
  let doc =
    "The SMTP destination for outgoing mailing list emails (typically a signer \
     such as nec)."
  in
  let parser = Ipaddr.of_string and pp = Ipaddr.pp in
  let ipaddr = Arg.conv (parser, pp) in
  let open Arg in
  required & opt (some ipaddr) None & info [ "destination" ] ~doc ~docv:"IPADDR"

let submission_destination =
  let doc =
    "The SMTP destination for administrative emails generated by the mailing \
     list manager (subscription confirmations, etc.), typically a DKIM-only \
     signer."
  in
  let parser = Ipaddr.of_string and pp = Ipaddr.pp in
  let ipaddr = Arg.conv (parser, pp) in
  let open Arg in
  required
  & opt (some ipaddr) None
  & info [ "submission-destination" ] ~doc ~docv:"IPADDR"

let forward_granted_for =
  let doc =
    "CIDR prefix of peers whose emails should be forwarded directly to real \
     destinations (typically the local network where nec resides)."
  in
  let parser = Ipaddr.Prefix.of_string and pp = Ipaddr.Prefix.pp in
  let cidr = Arg.conv (parser, pp) in
  let open Arg in
  value & opt_all cidr [] & info [ "forward-granted-for" ] ~doc ~docv:"CIDR"

let docs_cert = "TLS CERTIFICATE"

let cert_dns =
  let doc =
    "Address of the DNS server for certificate retrieval. If it is not \
     specified, a self-signed certificate is used."
  in
  let parser str = Ipaddr.with_port_of_string ~default:53 str in
  let pp ppf (ip, port) = Fmt.pf ppf "%a:%d" Ipaddr.pp ip port in
  let addr = Arg.conv (parser, pp) in
  let open Arg in
  value
  & opt (some addr) None
  & info [ "cert-dns" ] ~doc ~docs:docs_cert ~docv:"IPADDR:PORT"

let cert_dns_key =
  let doc = "DNS TSIG key for certificate retrieval and updates." in
  let parser = Dns.Dnskey.name_key_of_string in
  let pp = Fmt.using Dns.Dnskey.name_key_to_string Fmt.string in
  let key = Arg.conv (parser, pp) in
  let open Arg in
  value
  & opt (some key) None
  & info [ "cert-dns-key" ] ~doc ~docs:docs_cert ~docv:"NAME:ALGORITHM:DATA"

let cert_key_seed =
  let doc = "Seed for generating the CSR private key (base64-encoded)." in
  let parser str = Base64.decode str in
  let pp ppf str = Fmt.string ppf (Base64.encode_exn ~pad:true str) in
  let seed = Arg.conv (parser, pp) in
  let open Arg in
  required
  & opt (some seed) None
  & info [ "cert-key-seed" ] ~doc ~docs:docs_cert ~docv:"SEED"

let setup_cert (sinfo, _) cert_dns dns_key seed =
  let* hostname =
    match sinfo.Ptt.domain with
    | Domain vs ->
        let* raw = Domain_name.of_strings vs in
        Domain_name.host raw
    | IPv4 ipv4 -> Ok (Ipaddr.V4.to_domain_name ipv4)
    | IPv6 ipv6 -> Ok (Ipaddr.V6.to_domain_name ipv6)
    | Extension _ ->
        error_msgf "Impossible to launch a SMTP server with such domain: %a"
          Colombe.Domain.pp sinfo.Ptt.domain
  in
  match (cert_dns, dns_key) with
  | None, _ -> Ok (hostname, `Self_signed, seed)
  | Some _, None -> error_msgf "--cert-dns requires --cert-dns-key"
  | Some dns, Some key -> Ok (hostname, `Dns (key, dns), seed)

let setup_cert =
  let open Term in
  const setup_cert
  $ Unik_cli.term_info
  $ cert_dns
  $ cert_dns_key
  $ cert_key_seed
  |> term_result

let admin =
  let parser str =
    match String.split_on_char ':' str with
    | [ addr ] -> begin
        let fn m = (None, Colombe_emile.to_forward_path m) in
        Result.map fn (Emile.of_string addr)
        |> Result.map_error @@ function
           | `Msg _ as err -> err
           | `Invalid _ -> msgf "Invalid email: %S" addr
      end
    | local :: addr ->
        let addr = String.concat ":" addr in
        begin match (Emile.of_string addr, Mlm.local_of_string local) with
        | Ok mailbox, Ok local ->
            let local = Colombe_emile.of_local local in
            let forward_path = Colombe_emile.to_forward_path mailbox in
            Ok (Some local, forward_path)
        | Ok mailbox, Error _ ->
            let forward_path = Colombe_emile.to_forward_path mailbox in
            Ok (None, forward_path)
        | _ -> error_msgf "Impossible to parse %S as a email address" str
        end
    | [] -> assert false
  in
  (* NOTE(dinosaure): the [Option.get] should be safe because we don't try to
     encode [Postmaster] and/or [Domain]. *)
  let pp ppf = function
    | None, mailbox ->
        let mailbox = Colombe_emile.of_forward_path mailbox in
        let mailbox = Option.get mailbox in
        Fmt.string ppf (Emile.to_string mailbox)
    | Some local, mailbox ->
        let mailbox = Colombe_emile.of_forward_path mailbox in
        let mailbox = Option.get mailbox in
        Fmt.pf ppf "%s:%s" (Mlm.local_to_string local) (Emile.to_string mailbox)
  in
  let admin = Arg.conv (parser, pp) in
  let doc = "Email address to send administrative emails." in
  let open Arg in
  value & opt (some admin) None & info [ "admin" ] ~doc ~docv:"[LOCAL:]EMAIL"

let forward_to =
  let doc =
    "Delivers all outgoing emails to the given IP address instead of the mail \
     exchange servers of the recipients."
  in
  let ipaddr = Arg.conv (Ipaddr.of_string, Ipaddr.pp) in
  let open Arg in
  value & opt (some ipaddr) None & info [ "forward-to" ] ~doc ~docv:"IPADDR"

let term =
  let open Term in
  const run
  $ Mnet_cli.setup_logs
  $ Mnet_cli.setup "service"
  $ Unik_cli.term_info
  $ Mnet_dns_cli.setup ()
  $ forward_granted_for
  $ destination
  $ submission_destination
  $ setup_cert
  $ admin
  $ forward_to

let cmd =
  let info = Cmd.info "lipap" ~doc:"Mailing list manager unikernel" in
  Cmd.v info term

let () = Cmd.(exit @@ eval cmd)
