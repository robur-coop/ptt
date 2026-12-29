let src = Logs.Src.create "ptt.temp"

module Log = (val Logs.src_log src : Logs.LOG)

module Key = struct
  include Mrmime.MessageID

  let hash = Hashtbl.hash
end

module Value = struct
  type t = {
      from: Colombe.Path.t
    ; recipient: Colombe.Path.t
    ; messageID: Mrmime.MessageID.t
    ; size: int
    ; send_at: Ptime.t
    ; attempt: int
    ; counter: int
  }

  let weight { size; _ } = size

  let json =
    let address =
      let enc path = Emile.to_string (Colombe_emile.of_path path) in
      let dec str =
        match Emile.of_string str with
        | Ok mailbox -> Colombe_emile.to_path mailbox
        | Error _ -> Fmt.failwith "Invalid email address: %S" str
      in
      Jsont.map ~dec ~enc Jsont.string
    in
    let messageID =
      let enc (local, (domain : Mrmime.MessageID.domain)) =
        let domain = (domain :> Emile.domain) in
        let mailbox = { Emile.name= None; local; domain= (domain, []) } in
        Emile.to_string mailbox
      in
      let dec str =
        match Emile.of_string str with
        | Ok { local; domain= (#Mrmime.MessageID.domain as domain), []; _ } ->
            (local, domain)
        | Ok v -> Fmt.failwith "Invalid Message-ID: %a" Emile.pp_mailbox v
        | Error _ -> Fmt.failwith "Invalid Message-ID: %S" str
      in
      Jsont.map ~dec ~enc Jsont.string
    in
    let ptime =
      let enc t = Ptime.to_rfc3339 t in
      let dec str =
        match Ptime.of_rfc3339 str with
        | Ok (t, _, _) -> t
        | Error _ -> Fmt.failwith "Invalid RFC3339 date: %S" str
      in
      Jsont.map ~enc ~dec Jsont.string
    in
    let fn from recipient messageID size send_at attempt counter =
      { from; recipient; messageID; size; send_at; attempt; counter }
    in
    let open Jsont in
    Object.map fn
    |> Object.mem "from" ~enc:(fun t -> t.from) address
    |> Object.mem "recipient" ~enc:(fun t -> t.recipient) address
    |> Object.mem "messageID" ~enc:(fun t -> t.messageID) messageID
    |> Object.mem "size" ~enc:(fun t -> t.size) int
    |> Object.mem "send_at" ~enc:(fun t -> t.send_at) ptime
    |> Object.mem "attempt" ~enc:(fun t -> t.attempt) int
    |> Object.mem "counter" ~enc:(fun t -> t.counter) int
    |> Object.finish
end

module Cache = Lru.M.Make (Key) (Value)

type 'fs t = {
    get: 'fs -> Mrmime.MessageID.t -> string
  ; add: 'fs -> Mrmime.MessageID.t -> string -> unit
  ; rem: 'fs -> Mrmime.MessageID.t -> unit
  ; entries: Cache.t
  ; store: 'fs t -> unit
  ; bounces: Bounces.t
  ; fs: 'fs
  ; info: Facteur.info
  ; client: Facteur.t
  ; resolver: Ptt.resolver
}

type entry = Value.t = {
    from: Colombe.Path.t
  ; recipient: Colombe.Path.t
  ; messageID: Mrmime.MessageID.t
  ; size: int
  ; send_at: Ptime.t
  ; attempt: int
  ; counter: int
}

type 'fs action = {
    get: 'fs -> Mrmime.MessageID.t -> string
  ; add: 'fs -> Mrmime.MessageID.t -> string -> unit
  ; rem: 'fs -> Mrmime.MessageID.t -> unit
}

let _20MB = 20 * 1024 * 1024
let _1m = 60_000_000_000
let max_attempts = 8

let next_attempt client { Colombe.Path.domain; _ } attempt =
  let span = Ptime.Span.of_int_s (900 * (1 lsl attempt)) in
  let next = Option.get (Ptime.add_span (Mirage_ptime.now ()) span) in
  match Facteur.paused_until client domain with
  | Some until when Ptime.is_later until ~than:next -> until
  | _ -> next

let cache () =
  let entries = Cache.create 0x100 in
  Cache.resize _20MB entries; entries

let create ~info ?(store = ignore) client resolver fs action bounces =
  let entries = cache () in
  let { get; add; rem } = action in
  { get; add; rem; entries; store; bounces; fs; info; client; resolver }

let list = Jsont.list Value.json

let json ~info ?(store = ignore) client resolver fs action bounces =
  let entries =
    let dec lst =
      let entries = cache () in
      let fn ({ Value.messageID; _ } as entry) =
        Cache.add messageID entry entries
      in
      List.iter fn lst; entries
    in
    let enc entries =
      let fn _k entry acc = entry :: acc in
      Cache.fold fn [] entries
    in
    Jsont.map ~enc ~dec (Jsont.list Value.json)
  in
  let enc { entries; _ } = entries in
  let dec entries =
    let { get; add; rem } = action in
    { get; add; rem; entries; store; bounces; fs; info; client; resolver }
  in
  Jsont.map ~enc ~dec entries

let messageID ?g t =
  let now = Mirage_ptime.now () in
  let now = Ptime.to_float_s now in
  let now = Int64.of_float now in
  let seed = Mirage_crypto_rng.generate ?g 16 in
  let uuid = Uuidm.v4 (Bytes.of_string seed) in
  let uuid = Uuidm.to_string uuid in
  let local = Fmt.str "%Ld.%s" now uuid in
  let str = Fmt.str "<%s@%s>" local (Colombe.Domain.to_string t.info.domain) in
  Mrmime.MessageID.of_string str |> Result.get_ok

let add_new_failure t ~counter ~from recipient str =
  let messageID = messageID t in
  let send_at = next_attempt t.client recipient 0 in
  let size = String.length str in
  let attempt = 0 in
  let entry =
    { Value.from; recipient; messageID; size; send_at; attempt; counter }
  in
  Log.debug (fun m ->
      m "Add %a as a message to re-send later (%a)" Mrmime.MessageID.pp
        messageID (Ptime.pp_rfc3339 ()) send_at);
  Cache.add messageID entry t.entries;
  t.add t.fs messageID str;
  let rec trim () =
    if Cache.weight t.entries > Cache.capacity t.entries then
      match Cache.lru t.entries with
      | Some (messageID, _) ->
          Log.warn (fun m ->
              m "Remove %a, too old and we need free space" Mrmime.MessageID.pp
                messageID);
          t.rem t.fs messageID;
          Cache.remove messageID t.entries;
          trim ()
      | None -> ()
  in
  trim (); t.store t

let ready (t : _ t) =
  let than = Mirage_ptime.now () in
  let fn messageID entry acc =
    if Ptime.is_earlier entry.Value.send_at ~than then (messageID, entry) :: acc
    else acc
  in
  Cache.fold fn [] t.entries

let retry ~give_up (t : _ t)
    (messageID, ({ Value.from; recipient; attempt; _ } as entry)) =
  let str = t.get t.fs messageID in
  let email = Facteur.of_string str in
  let rcpts = [ Colombe.Forward_path.Forward_path recipient ] in
  let results =
    Facteur.sendmail t.client ~info:t.info t.resolver ~from:(Some from) rcpts
      email
  in
  let forget () =
    t.rem t.fs messageID;
    Cache.remove messageID t.entries
  in
  begin match results with
  | [] -> forget ()
  | (_, err) :: _ when Facteur.is_temporary err && attempt + 1 < max_attempts ->
      let attempt = attempt + 1 in
      let send_at = next_attempt t.client recipient attempt in
      Log.warn (fun m ->
          m "Unable to send an email to %a (retry at %a): %a" Colombe.Path.pp
            recipient (Ptime.pp_rfc3339 ()) send_at Facteur.pp_error err);
      Cache.add messageID { entry with attempt; send_at } t.entries
  | (_, err) :: _ ->
      Log.err (fun m ->
          m "Give up sending an email to %a: %a" Colombe.Path.pp recipient
            Facteur.pp_error err);
      Bounces.failure_for_without_deletion t.bounces ~counter:entry.counter
        recipient;
      forget ();
      give_up ~counter:entry.counter ~from recipient err str
  end;
  t.store t

let rec clean_up orphans =
  match Miou.care orphans with
  | Some None | None -> ()
  | Some (Some prm) ->
      let _ = Miou.await prm in
      clean_up orphans

module Domains = Map.Make (Colombe.Domain)

type give_up =
     counter:int
  -> from:Colombe.Path.t
  -> Colombe.Path.t
  -> Facteur.error
  -> string
  -> unit

let daemon ?(give_up = fun ~counter:_ ~from:_ _ _ _ -> ()) t =
  let slots = Cattery.create 8 (Fun.const ()) in
  (* NOTE(dinosaure): we bound the memory usage. *)
  let busy = ref Domains.empty in
  (* NOTE(dinosaure): we avoid a duplicate task for the same domain. *)
  let retry ((messageID, _) as entry) =
    Cattery.use slots @@ fun () ->
    try if Cache.mem messageID t.entries then retry ~give_up t entry with
    | Miou.Cancelled as exn -> raise exn
    | exn -> Log.err (fun m -> m "Unable to retry: %s" (Printexc.to_string exn))
  in
  let group acc ((_, { Value.recipient; _ }) as entry) =
    Domains.add_to_list recipient.domain entry acc
  in
  let rec go orphans =
    clean_up orphans;
    let fn domain entries =
      if not (Domains.mem domain !busy) then begin
        busy := Domains.add domain () !busy;
        let _ =
          Miou.async ~orphans @@ fun () ->
          List.iter retry entries;
          busy := Domains.remove domain !busy
        in
        ()
      end
    in
    Domains.iter fn (List.fold_left group Domains.empty (ready t));
    Mkernel.sleep _1m;
    go orphans
  in
  go (Miou.orphans ())
