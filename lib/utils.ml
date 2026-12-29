let msgf fmt = Fmt.kstr (fun msg -> `Msg msg) fmt
let error_msgf fmt = Fmt.kstr (fun msg -> Error (`Msg msg)) fmt

type error =
  [ Dmarc.Verify.error
  | `Invalid_email
  | `Not_enough
  | `Invalid_domain_key of Arc.t
  | `Missing_authentication_results ]

let pp_error ppf = function
  | #Dmarc.Verify.error as err -> Dmarc.Verify.pp_error ppf err
  | `Not_enough -> Fmt.string ppf "Email truncated"
  | `Invalid_domain_key _ -> Fmt.string ppf "Invalid domain key"
  | `Missing_authentication_results ->
      Fmt.string ppf "Missing authentication results"

type dmarc = Dmarc.Verify.info

let dmarc ~ctx dns =
  let rec until_await decoder =
    match Dmarc.Verify.decode decoder with
    | #Dmarc.Verify.error as err -> `Error err
    | `Info value -> `Ok value
    | `Query (decoder, domain_name, Dns.Rr_map.K record) ->
        let resp = Mnet_dns.get_resource_record dns record domain_name in
        until_await (Dmarc.Verify.response decoder record resp)
    | `Await decoder -> `Continue decoder
  in
  let rec until_info decoder =
    match Dmarc.Verify.decode decoder with
    | #Dmarc.Verify.error as err -> Error err
    | `Info value -> Ok value
    | `Query (decoder, domain_name, Dns.Rr_map.K record) ->
        let resp = Mnet_dns.get_resource_record dns record domain_name in
        until_info (Dmarc.Verify.response decoder record resp)
    | `Await _decoder -> Error `Not_enough
  in
  let init () = `Continue (Dmarc.Verify.decoder ~ctx ())
  and push acc str =
    match acc with
    | `Continue decoder when String.length str > 0 ->
        let len = String.length str in
        let decoder = Dmarc.Verify.src decoder str 0 len in
        until_await decoder
    | (`Continue _ | `Ok _ | `Error _) as value -> value
  and full _ = false
  and stop = function
    | `Ok value -> Ok value
    | `Error err -> Error err
    | `Continue decoder ->
        let decoder = Dmarc.Verify.src decoder String.empty 0 0 in
        until_info decoder
  in
  Flux.Sink { init; push; full; stop }

let dkim ~key v =
  let init () = `Await (Dkim.Sign.signer ~key v)
  and push state str =
    match state with
    | `Await signer when String.length str > 0 ->
        Logs.debug (fun m -> m "Sign +%d byte(s)" (String.length str));
        let signer = Dkim.Sign.fill signer str 0 (String.length str) in
        Dkim.Sign.sign signer
    | `Await _ | `Malformed _ | `Signature _ -> state
  and full = Fun.const false in
  let rec stop = function
    | `Malformed _ ->
        Logs.err (fun m -> m "Invalid email according to our signer");
        Error `Invalid_email
    | `Signature v ->
        Logs.debug (fun m -> m "Signer terminated properly");
        Ok v
    | `Await signer ->
        Logs.debug (fun m -> m "Stop signing");
        let signer = Dkim.Sign.fill signer String.empty 0 0 in
        stop (Dkim.Sign.sign signer)
  in
  Flux.Sink { init; push; full; stop }

let request dns domain_name =
  let resp = Mnet_dns.getaddrinfo dns Dns.Rr_map.Txt domain_name in
  match resp with
  | Ok (_ttl, txts) ->
      let txts = Dns.Rr_map.Txt_set.elements txts in
      let txts =
        List.map
          (Fun.compose (String.concat "") (String.split_on_char ' '))
          txts
      in
      let txts = String.concat "" txts in
      begin match Dkim.domain_key_of_string txts with
      | Ok dk -> (domain_name, `Domain_key dk)
      | Error (`Msg msg) -> (domain_name, `DNS_error msg)
      end
  | Error (`Msg msg) -> (domain_name, `DNS_error msg)

let requests dns queries =
  let fn domain_name = Miou.async @@ fun () -> request dns domain_name in
  let tbl = Array.of_list queries in
  let prms = List.map fn queries in
  let results = Miou.await_all prms in
  let fn idx = function
    | Ok value -> value
    | Error exn ->
        let msg = Fmt.str "Unexpected exception: %s" (Printexc.to_string exn) in
        (tbl.(idx), `DNS_error msg)
  in
  List.mapi fn results

let chain dns =
  let rec until_await decoder =
    match Arc.Verify.decode decoder with
    | `Queries (decoder, set) ->
        begin match Arc.Verify.queries set with
        | Error _ -> `Error (`Invalid_domain_key set)
        | Ok queries ->
            let responses = requests dns queries in
            let decoder = Arc.Verify.response decoder responses in
            let decoder = Result.get_ok decoder in
            (* NOTE(dinosaure): should be safe. *)
            until_await decoder
        end
    | `Malformed msg ->
        Logs.err (fun m -> m "Malformed email: %s" msg);
        `Error `Invalid_email
    | `Chain chain -> `Ok chain
    | `Await decoder -> `Continue decoder
  in
  let rec until_chain decoder =
    match Arc.Verify.decode decoder with
    | `Queries (decoder, set) ->
        begin match Arc.Verify.queries set with
        | Error _ -> Error (`Invalid_domain_key set)
        | Ok queries ->
            let responses = requests dns queries in
            let decoder = Arc.Verify.response decoder responses in
            let decoder = Result.get_ok decoder in
            (* NOTE(dinosaure): should be safe. *)
            until_chain decoder
        end
    | `Malformed msg ->
        Logs.err (fun m -> m "Malformed email: %s" msg);
        Error `Invalid_email
    | `Chain chain -> Ok chain
    | `Await _ -> assert false
  in
  let init () = `Continue (Arc.Verify.decoder ())
  and push state str =
    match state with
    | `Continue decoder when String.length str > 0 ->
        let decoder = Arc.Verify.src decoder str 0 (String.length str) in
        until_await decoder
    | `Continue _ | `Ok _ | `Error _ -> state
  and full _ = false
  and stop = function
    | `Error err -> Error err
    | `Ok chain -> Ok chain
    | `Continue decoder ->
        let decoder = Arc.Verify.src decoder String.empty 0 0 in
        until_chain decoder
  in
  Flux.Sink { init; push; full; stop }

let arc ~seal ~msgsig ~receiver ?results keys chain =
  let signer = Arc.Sign.signer ~seal ~msgsig ~receiver ?results keys chain in
  let init = Fun.const (`Await signer)
  and push state str =
    match state with
    | `Await t when String.length str > 0 ->
        let t = Arc.Sign.fill t str 0 (String.length str) in
        Arc.Sign.sign t
    | `Await _ | `Set _ | `Malformed _ | `Missing_authentication_results ->
        state
  and full = function `Await _ -> false | _ -> true in
  let rec stop = function
    | `Await t ->
        let t = Arc.Sign.fill t String.empty 0 0 in
        stop (Arc.Sign.sign t)
    | `Set set -> Ok set
    | `Malformed msg ->
        Logs.err (fun m -> m "Malformed email: %s" msg);
        Error `Invalid_email
    | `Missing_authentication_results -> Error `Missing_authentication_results
  in
  Flux.Sink { init; push; full; stop }

type field = Mrmime.Field_name.t * Unstrctrd.t

let p =
  let open Mrmime in
  let unstructured = Field.(Witness Unstructured) in
  let open Field_name in
  Map.empty
  |> Map.add date unstructured
  |> Map.add from unstructured
  |> Map.add sender unstructured
  |> Map.add reply_to unstructured
  |> Map.add (v "To") unstructured
  |> Map.add cc unstructured
  |> Map.add bcc unstructured
  |> Map.add subject unstructured
  |> Map.add message_id unstructured
  |> Map.add comments unstructured
  |> Map.add content_type unstructured
  |> Map.add content_encoding unstructured

let to_unstrctrd : type a. a Mrmime.Field.t -> a -> Unstrctrd.t =
 fun w v ->
  match w with
  | Mrmime.Field.Unstructured ->
      let fold acc = function
        | #Unstrctrd.elt as elt -> elt :: acc
        | _ -> acc
      in
      let unstrctrd = List.fold_left fold [] v in
      Result.get_ok (Unstrctrd.of_list (List.rev unstrctrd))
  | _ -> assert false

let headers =
  let open Mrmime in
  let rec until_await fields decoder =
    match Hd.decode decoder with
    | `Field field ->
        let (Field.Field (fn, w, v)) = Location.prj field in
        let value = to_unstrctrd w v in
        until_await ((fn, value) :: fields) decoder
    | `Malformed _ -> `Error `Invalid_email
    | `End _prelude -> `Ok (List.rev fields)
    | `Await -> `Continue (fields, decoder)
  in
  let rec until_end fields decoder =
    match Hd.decode decoder with
    | `Field field ->
        let (Field.Field (fn, w, v)) = Location.prj field in
        let value = to_unstrctrd w v in
        until_end ((fn, value) :: fields) decoder
    | `Malformed _ -> Error `Invalid_email
    | `End _prelude -> Ok (List.rev fields)
    | `Await -> Error `Not_enough
  in
  let init () = `Continue ([], Hd.decoder p)
  and push acc str =
    match acc with
    | `Continue (fields, decoder) when String.length str > 0 ->
        let len = String.length str in
        Hd.src decoder str 0 len; until_await fields decoder
    | (`Continue _ | `Ok _ | `Error _) as value -> value
  and full _ = false
  and stop = function
    | `Ok value -> Ok value
    | `Error err -> Error err
    | `Continue (fields, decoder) ->
        Hd.src decoder String.empty 0 0;
        until_end fields decoder
  in
  Flux.Sink { init; push; full; stop }

(* NOTE(dinosaure): [Flux.Sink.string] doubles its buffer when it is full and
   copies everything each time. We keep small blocks and copy them once. *)
let gather finish =
  let block = 0x10000 in
  let init () = (Buffer.create block, [])
  and push (buf, blocks) str =
    Buffer.add_string buf str;
    if Buffer.length buf < block then (buf, blocks)
    else
      let blocks = Buffer.contents buf :: blocks in
      Buffer.clear buf; (buf, blocks)
  and full _ = false
  and stop (buf, blocks) = finish (List.rev (Buffer.contents buf :: blocks)) in
  Flux.Sink { init; push; full; stop }

let to_string = gather (String.concat "")

let to_bstr =
  gather @@ fun blocks ->
  let fn acc str = acc + String.length str in
  let bstr = Bstr.create (List.fold_left fn 0 blocks) in
  let fn dst_off str =
    let len = String.length str in
    Bstr.blit_from_string str ~src_off:0 bstr ~dst_off ~len;
    dst_off + len
  in
  ignore (List.fold_left fn 0 blocks);
  bstr

let save_into bstr =
  let open Flux in
  let init = Fun.const (0, bstr)
  and push (dst_off, bstr) str =
    (* NOTE(dinosaure): emails larger than [bstr] are rejected by [Ptt]. *)
    let len = Int.min (String.length str) (Bstr.length bstr - dst_off) in
    Bstr.blit_from_string str ~src_off:0 bstr ~dst_off ~len;
    (dst_off + len, bstr)
  and full (dst_off, bstr) = Bstr.length bstr = dst_off
  and stop (len, bstr) = Bstr.sub bstr ~off:0 ~len in
  Sink { init; push; full; stop }

let from_bstr bstr =
  let pull off =
    let len = Int.min (Bstr.length bstr - off) 0x3fff in
    if len = 0 then None else Some (Bstr.sub_string bstr ~off ~len, off + len)
  in
  Flux.Source.unfold 0 pull

let get_identifier_from_signature unstrctrd =
  let ( let* ) = Result.bind in
  let* m = Dkim.of_unstrctrd_to_map unstrctrd in
  let none = msgf "Missing i field" in
  let* i = Option.to_result ~none (Dkim.get_key "i" m) in
  match int_of_string_opt i with
  | Some i -> Ok i
  | None -> error_msgf "Invalid ARC signature"

let get_identifier_from_authentication_results =
  let parser =
    let open Angstrom in
    let p = Dmarc.Authentication_results.Decoder.authres_payload in
    let is_white = function ' ' | '\t' -> true | _ -> false in
    let is_digit = function '0' .. '9' -> true | _ -> false in
    let ignore_spaces = skip_while is_white in
    ignore_spaces
    *> string "i"
    *> ignore_spaces
    *> char '='
    *> ignore_spaces
    *> take_while1 is_digit
    >>= fun uid ->
    ignore_spaces *> char ';' >>= fun _ ->
    p >>= fun _ -> return (int_of_string uid)
  in
  fun unstrctrd ->
    let ( let* ) = Result.bind in
    let v = Unstrctrd.fold_fws unstrctrd in
    let* v = Unstrctrd.without_comments v in
    let str = Unstrctrd.to_utf_8_string v in
    match Angstrom.parse_string ~consume:All parser str with
    | Ok uid -> Ok uid
    | Error _ -> error_msgf "Invalid ARC authentication results"

let compare_arc_fields a b =
  match (a, b) with
  | (a, _, _, _), (b, _, _, _) when a <> b -> Int.compare a b
  | (_, `Results, _, _), (_, `Results, _, _) -> 0
  | (_, `Results, _, _), _ -> -1
  | (_, `Msgsig, _, _), (_, `Msgsig, _, _) -> 0
  | (_, `Msgsig, _, _), (_, `Seal, _, _) -> -1
  | (_, `Seal, _, _), (_, `Seal, _, _) -> 0
  | _, _ -> 1

let is_arc_seal = Mrmime.Field_name.(equal (v "ARC-Seal"))

let is_arc_message_signature =
  Mrmime.Field_name.(equal (v "ARC-Message-Signature"))

let is_arc_authentication_results =
  Mrmime.Field_name.(equal (v "ARC-Authentication-Results"))

let chain_from_headers hdrs =
  let fn (field_name, unstrctrd) =
    if is_arc_seal field_name then
      match get_identifier_from_signature unstrctrd with
      | Ok uid -> Some (uid, `Seal, field_name, unstrctrd)
      | Error _ -> None
    else if is_arc_message_signature field_name then
      match get_identifier_from_signature unstrctrd with
      | Ok uid -> Some (uid, `Msgsig, field_name, unstrctrd)
      | Error _ -> None
    else if is_arc_authentication_results field_name then
      match get_identifier_from_authentication_results unstrctrd with
      | Ok uid -> Some (uid, `Results, field_name, unstrctrd)
      | Error _ -> None
    else None
  in
  let chain = List.filter_map fn hdrs in
  let chain = List.sort compare_arc_fields chain in
  let rec aggregate sets = function
    | [] -> sets
    | (u0, `Results, f0, v0)
      :: (u1, `Msgsig, f1, v1)
      :: (u2, `Seal, f2, v2)
      :: rest ->
        if u0 = u1 && u1 = u2 then
          aggregate (((f0, v0), (f1, v1), (f2, v2)) :: sets) rest
        else aggregate sets rest
    | _ :: rest -> aggregate sets rest
  in
  aggregate [] chain

let aresults ~receiver ppf =
  let open Prettym in
  eval ppf
    [
      string $ "Authentication-Results"; char $ ':'; spaces 1
    ; !!(Dmarc.Encoder.field ~receiver)
    ]

let last_arc_set hdrs =
  let ( let* ) = Result.bind in
  let is_arc_seal =
    let open Mrmime.Field_name in
    equal (v "ARC-Seal")
  in
  let get_arc_signature unstrctrd =
    let* m = Dkim.of_unstrctrd_to_map unstrctrd in
    let none = msgf "Missing i ARC field" in
    let* i = Option.to_result ~none (Dkim.get_key "i" m) in
    let none = msgf "Invalid unique ARC ID value" in
    let* i = Option.to_result ~none (int_of_string_opt i) in
    let* t = Dkim.map_to_t m in
    Ok (i, t, m)
  in
  let rec go uid = function
    | (field_name, unstrctrd) :: hdrs ->
        if is_arc_seal field_name then
          match get_arc_signature unstrctrd with
          | Ok (uid', _, _) -> go (Int.max uid uid') hdrs
          | Error _ -> go uid hdrs
        else go uid hdrs
    | [] -> uid
  in
  go 0 hdrs

let receiver ~info =
  match info.Ptt.domain with
  | Colombe.Domain.Domain ds -> `Domain ds
  | IPv4 ipv4 -> `Addr (Emile.IPv4 ipv4)
  | IPv6 ipv6 -> `Addr (Emile.IPv6 ipv6)
  | Extension (k, v) -> `Addr (Emile.Ext (k, v))

let static destination =
  let gethostbyname ipaddrs _ = Result.ok ipaddrs
  and getmxbyname _ mail_exchange =
    Ok (Dns.Rr_map.Mx_set.singleton { preference= 0; mail_exchange })
  in
  Ptt.Resolver { gethostbyname; getmxbyname; dns= [ destination ] }

let resolver_from_dns dns =
  let ( let* ) = Result.bind in
  let gethostbyname dns domain_name =
    let ipv4 = Mnet_dns.gethostbyname dns domain_name in
    let ipv6 = Mnet_dns.gethostbyname6 dns domain_name in
    match (ipv4, ipv6) with
    | Ok ipv4, Ok ipv6 -> Ok [ Ipaddr.V4 ipv4; Ipaddr.V6 ipv6 ]
    | Ok ipv4, Error _ -> Ok [ Ipaddr.V4 ipv4 ]
    | Error _, Ok ipv6 -> Ok [ Ipaddr.V6 ipv6 ]
    | (Error _ as err), _ -> err
  in
  let getmxbyname dns domain_name =
    let* _ttl, mxs = Mnet_dns.getaddrinfo dns Dns.Rr_map.Mx domain_name in
    Ok mxs
  in
  Ptt.Resolver { gethostbyname; getmxbyname; dns }

let spf ~peer m =
  let sender =
    match (fst m.Ptt.from, m.Ptt.domain_from) with
    | Some path, _ -> `MAILFROM path
    | None, Colombe.Domain.Domain vs
      when Domain_name.(of_strings vs) |> Result.is_ok ->
        `HELO (Domain_name.of_strings_exn vs)
    | None, _ -> `HELO (Domain_name.raw (Ipaddr.to_domain_name peer))
  in
  Uspf.(with_sender sender (with_ip peer empty))

type verdict =
  [ `Ok | `Requested_action_not_taken of [ `Temporary | `Permanent ] ]

let is_forged (dmarc : dmarc) =
  match (dmarc.result, dmarc.policy, dmarc.spf) with
  | `Pass, _, _ -> false
  | `Fail, Some { applied= `Reject; _ }, _ -> true
  | _, _, (`Fail | `Softfail) -> true
  | _ -> false

let temporary : verdict = `Requested_action_not_taken `Temporary
let permanent : verdict = `Requested_action_not_taken `Permanent

exception Terminated
exception Truncated

type ('a, 'm) receive =
     'a
  -> 'm Miou.Computation.t * Ptt.oc
  -> string Flux.Bqueue.c
  -> (unit, string) result

type 'm handler = 'm -> string Flux.stream -> verdict

let serve ~pool ~peer:(peer, port) receive handler =
  Cattery.use pool @@ fun v ->
  let ic = Miou.Computation.create () in
  let oc = Miou.Computation.create () in
  let q = Flux.Bqueue.(create with_close) 0x7ff in
  let server =
    Miou.async @@ fun () ->
    let result =
      try receive v (ic, oc) q with exn -> Error (Printexc.to_string exn)
    in
    let terminated = (Terminated, Printexc.get_callstack 0) in
    ignore (Miou.Computation.try_cancel ic terminated);
    let fn msg = Logs.err (fun m -> m "%a:%d: %s" Ipaddr.pp peer port msg) in
    Result.iter_error fn result
  in
  let next () =
    match Flux.Bqueue.get q with
    | Some str -> Some (str, ())
    | None when Miou.Computation.is_running oc -> None
    | None -> raise Truncated
  in
  begin match Miou.Computation.await ic with
  | Error (exn, _) ->
      Logs.debug (fun m ->
          m "%a:%d: no email (%s)" Ipaddr.pp peer port (Printexc.to_string exn))
  | Ok m ->
      let stream = Flux.Stream.from (Flux.Source.unfold () next) in
      let verdict =
        try handler m stream
        with exn ->
          Logs.err (fun m ->
              m "%a:%d: email ignored: %s" Ipaddr.pp peer port
                (Printexc.to_string exn));
          temporary
      in
      (* The handler may not have consumed the whole email. *)
      Flux.Stream.drain (Flux.Stream.from (Flux.Source.bqueue q));
      ignore
        (Miou.Computation.try_return oc (verdict :> [ `Ok | Ptt.user's_error ]))
  end;
  ignore (Miou.await server)
