let msgf fmt = Fmt.kstr (fun msg -> `Msg msg) fmt
let error_msgf fmt = Fmt.kstr (fun msg -> Error (`Msg msg)) fmt
let ( let* ) = Result.bind
let src = Logs.Src.create "mlm"

module Log = (val Logs.src_log src : Logs.LOG)

let local_to_string local =
  let local = Colombe_emile.to_local local in
  Colombe.Path.Encoder.local_to_string local

let local_of_string str =
  let result =
    Angstrom.parse_string ~consume:All Colombe.Path.Decoder.local_part str
  in
  match result with
  | Ok local -> Ok local
  | Error _ -> error_msgf "Invalid local-part (according RFC 5321): %S" str

module Pending_subscriptions = struct
  module Key = struct
    include Colombe.Path

    let hash = Hashtbl.hash
  end

  module Value = struct
    type t = { expire_at: Ptime.t }

    let weight _ = 1
  end

  include Lru.M.Make (Key) (Value)
end

type t = {
    name: Emile.local
  ; domain: Colombe.Domain.t
  ; counter: int
  ; subscribers: Colombe.Path.t list
  ; moderators: Colombe.Path.t list
  ; pending: Pending_subscriptions.t
  ; store: t -> unit
}

let name t = local_to_string t.name

let to_emile t =
  let domain = Colombe_emile.of_domain t.domain in
  { Emile.name= None; local= t.name; domain= (domain, []) }

let to_path t = Colombe_emile.to_path (to_emile t)

let address t suffix =
  let local = Fmt.str "%s-%s" (name t) suffix in
  let local = `Dot_string (String.split_on_char '.' local) in
  { Colombe.Path.local; domain= t.domain; rest= [] }

let list_id t = Fmt.str "<%s.%a>" (name t) Colombe.Domain.pp t.domain

(* Variable Envelope Return Path

   NOTE(dinosaure): RFC5322 accepts '=' into the domain-part but RFC5321 disallows it.
   so it safe to use '=' as a separator instead of '@' and reconstruct, at least, the
   right part (the domain) safely. *)
let encode_verp { Colombe.Path.local; domain; _ } =
  let open Colombe in
  Fmt.str "%s=%s" (Path.Encoder.local_to_string local) (Domain.to_string domain)

let decode_verp str =
  match List.rev (String.split_on_char '=' str) with
  | domain :: rlocal ->
      let local = List.rev rlocal in
      let local = String.concat "=" local in
      let* domain = Colombe.Domain.of_string domain in
      let* local = local_of_string local in
      Ok { Colombe.Path.local; domain; rest= [] }
  | _ -> assert false
(* NOTE(dinosaure): impossible case, [String.split_on_char] returns always a non-empty list. *)

let signature t ~secret ~counter verp =
  let str = Fmt.str "%s:%d:%s" (name t) counter verp in
  let str = String.lowercase_ascii str in
  let hash = Digestif.SHA256.(to_hex (hmac_string ~key:secret str)) in
  String.sub hash 0 8

type outgoing = {
    sender: Colombe.Reverse_path.t
  ; recipients: Colombe.Forward_path.t list
  ; seq: string Flux.stream Seq.t
}

type tx = { sender: Colombe.Reverse_path.t; recipient: Colombe.Forward_path.t }

let make ~domain name =
  {
    name
  ; domain
  ; counter= 0
  ; subscribers= []
  ; moderators= []
  ; pending= Pending_subscriptions.create 0x7ff
  ; store= ignore
  }

let is_moderator ~from t =
  match from with
  | None -> false
  | Some path -> List.exists (Colombe.Path.equal path) t.moderators

let is_subscriber t path = List.exists (Colombe.Path.equal path) t.subscribers

let add_moderator t path =
  if List.exists (Colombe.Path.equal path) t.moderators then t
  else { t with moderators= path :: t.moderators }

let add_subscriber t path =
  if is_subscriber t path then t
  else { t with subscribers= path :: t.subscribers }

let remove_subscriber t path =
  let keep = Fun.negate (Colombe.Path.equal path) in
  { t with subscribers= List.filter keep t.subscribers }

let moderators { moderators; _ } = moderators

let messageID ?g t =
  let now = Mirage_ptime.now () in
  let now = Ptime.to_float_s now in
  let now = Int64.of_float now in
  let seed = Mirage_crypto_rng.generate ?g 16 in
  let uuid = Uuidm.v4 (Bytes.of_string seed) in
  let uuid = Uuidm.to_string uuid in
  let local = Fmt.str "%Ld.%s" now uuid in
  let str = Fmt.str "<%s@%s>" local (Colombe.Domain.to_string t.domain) in
  Mrmime.MessageID.of_string str |> Result.get_ok

let json ?(store = ignore) ~domain name =
  let path =
    let dec str =
      match Colombe.Path.of_string (Fmt.str "<%s>" str) with
      | Ok v -> v
      | Error (`Msg msg) -> failwith msg
    in
    let enc { Colombe.Path.local; domain; _ } =
      Fmt.str "%s@%s"
        (Colombe.Path.Encoder.local_to_string local)
        (Colombe.Domain.to_string domain)
    in
    Jsont.map ~enc ~dec Jsont.string
  in
  let open Jsont.Object in
  map (fun counter subscribers moderators ->
      let pending = Pending_subscriptions.create 0x7ff in
      { name; domain; counter; subscribers; moderators; pending; store })
  |> mem "counter" ~enc:(fun t -> t.counter) Jsont.int
  |> mem "subscribers" ~enc:(fun t -> t.subscribers) (Jsont.list path)
  |> mem "moderators" ~enc:(fun t -> t.moderators) (Jsont.list path)
  |> finish

let p =
  let open Mrmime in
  let u = Field.(Witness Unstructured) in
  Field_name.Map.empty
  |> Field_name.Map.add Field_name.date u
  |> Field_name.Map.add Field_name.from u
  |> Field_name.Map.add Field_name.sender u
  |> Field_name.Map.add Field_name.reply_to u
  |> Field_name.Map.add (Field_name.v "To") u
  |> Field_name.Map.add Field_name.cc u
  |> Field_name.Map.add Field_name.bcc u
  |> Field_name.Map.add Field_name.subject u
  |> Field_name.Map.add Field_name.message_id u
  |> Field_name.Map.add Field_name.content_type u
  |> Field_name.Map.add Field_name.content_encoding u

let parse bstr =
  let open Mrmime in
  let len = Bstr.length bstr in
  let tmp = Bytes.create 0x7ff in
  let decoder = Hd.decoder p in
  let rec go fields pos = function
    | `Field field -> Hd.decode decoder |> go (Location.prj field :: fields) pos
    | `End prelude ->
        let hdrl = pos - String.length prelude in
        let bodyl = Int.max 0 (len - hdrl) in
        let body = Bstr.sub bstr ~off:hdrl ~len:bodyl in
        let hdr = Header.of_list (List.rev fields) in
        Ok (hdr, body)
    | `Malformed _ -> error_msgf "Invalid email"
    | `Await when pos >= len ->
        Hd.src decoder String.empty 0 0;
        Hd.decode decoder |> go fields pos
    | `Await ->
        let available = Int.min (Bytes.length tmp) (len - pos) in
        Bstr.blit_to_bytes bstr ~src_off:pos tmp ~dst_off:0 ~len:available;
        Hd.src decoder (Bytes.unsafe_to_string tmp) 0 available;
        Hd.decode decoder |> go fields (pos + available)
  in
  go [] 0 `Await

let make_new_from t ~from =
  let open Mrmime.Mailbox in
  let name =
    match from with
    | None -> None
    | Some path ->
        let verp = encode_verp path in
        let str = Fmt.str "%s via %a" verp Emile.pp_local t.name in
        Some Phrase.(v [ w str ])
  in
  let domain = Colombe_emile.of_domain t.domain in
  make ?name t.name domain

let to_unstrctrd unstructured =
  let fold acc = function #Unstrctrd.elt as elt -> elt :: acc | _ -> acc in
  let unstrctrd = List.fold_left fold [] unstructured in
  Result.get_ok (Unstrctrd.of_list (List.rev unstrctrd))

let rewrite t ~from bstr =
  let open Mrmime in
  let* hdrs, (body : Bstr.t) = parse bstr in
  let hdrs = Header.remove_assoc Field_name.from hdrs in
  let from' = make_new_from t ~from in
  let hdrs = Header.add Field_name.from (Field.Mailboxes, [ from' ]) hdrs in
  let hdrs =
    if Header.exists Field_name.reply_to hdrs then hdrs
    else
      match Colombe_emile.of_reverse_path from with
      | None -> hdrs
      | Some m ->
          let v = (Field.Addresses, [ Address.mailbox m ]) in
          Header.add Field_name.reply_to v hdrs
  in
  let listID =
    let str = list_id t ^ "\r\n" in
    let v = Unstrctrd.of_string str |> Result.get_ok |> snd in
    (Field.Unstructured, (v :> Unstructured.t))
  in
  let listPost = Mailto.make [ to_emile t ] in
  let listPost = Mailto.to_unstrctrd listPost in
  let listPost = Mrmime.Field.(Unstructured, (listPost :> Unstructured.t)) in
  (* Sender required by Outlook. *)
  let sender = Mrmime.Field.(Mailbox, to_emile t) in
  let hdrs = Header.add (Field_name.v "List-Id") listID hdrs in
  let hdrs = Header.add (Field_name.v "Sender") sender hdrs in
  let hdrs = Header.add (Field_name.v "List-Post") listPost hdrs in
  let hdrs =
    (* NOTE(dinosaure): add Message-ID iff it does not exist. *)
    if Header.exists Field_name.message_id hdrs then hdrs
    else
      let messageID = messageID t in
      Header.add
        (Field_name.v "Message-Id")
        (Mrmime.Field.MessageID, messageID)
        hdrs
  in
  (* NOTE(dinosaure): we return a process which reconstruct our email /forever/.
     By this way, we avoid the copy of the body. *)
  let seq =
    Seq.forever @@ fun () ->
    let hdrs =
      (* NOTE(dinosaure): it's really important to not set [margin] and keep
         unstructured values as they are (without breaking if they exceed a
         margin, like 998 bytes). *)
      Prettym.to_stream ~margin:None ~new_line:"\r\n" Header.Encoder.header hdrs
    in
    let hdrs = Seq.of_dispenser hdrs in
    let hdrs = Seq.append hdrs (Seq.singleton "\r\n") in
    let src = Flux.Source.seq hdrs in
    let s0 = Flux.Stream.from src in
    let s1 = Flux.Stream.from (Utils.from_bstr body) in
    Flux.Stream.concat s0 s1
  in
  Ok seq

let is_loop t bstr =
  let open Mrmime in
  let* hdrs, _ = parse bstr in
  let fields = Header.assoc (Field_name.v "List-Id") hdrs in
  let fn = function
    | Field.Field (_, Unstructured, v) ->
        let default = to_unstrctrd v in
        let v = Unstrctrd.without_comments default in
        let v = Result.value ~default v in
        let v = Unstrctrd.fold_fws v in
        let v = Unstrctrd.to_utf_8_string v in
        let v = String.trim v in
        Some v
    | _ -> None
  in
  let fields = List.filter_map fn fields in
  Ok (List.exists (String.equal (list_id t)) fields)

let rewrite_and_forward t ~from recipients bstr =
  let* seq = rewrite t ~from bstr in
  Ok (t, [ { sender= from; recipients; seq } ], [])

let forward_incoming t ~from recipients bstr =
  let* is_loop = is_loop t bstr in
  let is_subscriber =
    let some = is_subscriber t in
    Option.fold ~none:false ~some from
  in
  if (not is_loop) && is_subscriber then
    rewrite_and_forward t ~from recipients bstr
  else Ok (t, [], [])

let forward_outgoing t ~secret =
  let counter = t.counter in
  let fn subscriber =
    let verp = encode_verp subscriber in
    let hash = signature t ~secret ~counter verp in
    let sender = address t (Fmt.str "return-%d-%s-%s" counter hash verp) in
    let recipient = Colombe.Forward_path.Forward_path subscriber in
    { sender= Some sender; recipient }
  in
  let ms = List.map fn t.subscribers in
  let t = { t with counter= counter + 1 } in
  t.store t;
  Ok (t, counter, ms)

let _10d = Ptime.Span.of_int_s 864000

let craft t ~subject ~dsts:to_ body =
  let open Mrmime in
  let messageID = Field.Field (Field_name.message_id, MessageID, messageID t) in
  let mime_version =
    let open Unstructured.Craft in
    let value = compile [ v "1.0" ] in
    Field.Field (Field_name.mime_version, Unstructured, value)
  in
  let date =
    let now = Mirage_ptime.now () in
    let now = Date.of_ptime ~zone:Date.Zone.GMT now in
    Field.Field (Field_name.date, Date, now)
  in
  let subject = Field.Field (Field_name.subject, Unstructured, subject) in
  let sender = Field.Field (Field_name.sender, Mailbox, to_emile t) in
  let content_type =
    let open Content_type in
    let params = Parameters.of_list [ ("charset", `Token "utf-8") ] in
    let v = make `Text (`Iana_token "plain") params in
    Field.Field (Field_name.content_type, Content, v)
  in
  let to_ =
    let fn m = `Mailbox (Colombe_emile.of_path m) in
    let addresses = List.map fn to_ in
    Field.Field (Field_name.v "To", Addresses, addresses)
  in
  let hdrs =
    let from = Field.Field (Field_name.from, Mailboxes, [ to_emile t ]) in
    Header.of_list
      [
        messageID; mime_version; date; subject; from; sender; content_type; to_
      ]
  in
  Seq.forever @@ fun () ->
  let consumed = ref false in
  let body () =
    if !consumed then None
    else begin
      consumed := true;
      let len = String.length body in
      Some (body, 0, len)
    end
  in
  let m = Mt.make hdrs Mt.simple (Mt.part body) in
  let dispenser = Mt.to_stream m in
  let seq = Seq.of_dispenser dispenser in
  let seq = Seq.map (fun (str, off, len) -> String.sub str off len) seq in
  Flux.Source.seq seq |> Flux.Stream.from

let subscribers t ~from =
  let open Mrmime in
  let subject =
    let open Unstructured.Craft in
    compile
      [ v (Fmt.str "List of subscribers for %a" Emile.pp_mailbox (to_emile t)) ]
  in
  let dsts = match from with None -> [] | Some path -> [ path ] in
  let fn = Fmt.str "- %a\r\n" Colombe.Path.pp in
  let subscribers = List.map fn t.subscribers in
  let body = "List of current subscribers:\r\n" :: subscribers in
  let seq = craft t ~subject ~dsts (String.concat "" body) in
  let recipients =
    List.map (fun p -> Colombe.Forward_path.Forward_path p) dsts
  in
  Ok (t, [], [ { sender= Some (to_path t); recipients; seq } ])

let subscribe t ~from =
  match from with
  | None -> Ok (t, [], [])
  | Some path
    when is_subscriber t path || Pending_subscriptions.mem path t.pending ->
      Ok (t, [], [])
  | Some path ->
      let open Mrmime in
      (* NOTE(dinosaure): let's craft a new email! *)
      let subject =
        let open Unstructured.Craft in
        compile [ v "New subscription" ]
      in
      let to_ command =
        let verp = encode_verp path in
        let path = address t (Fmt.str "subscribe-%s-%s" command verp) in
        Colombe.Forward_path.(Encoder.to_string (Forward_path path))
      in
      let body =
        Fmt.str
          "A new person %s would like to subscribe to our mailing list %s.\r\n\
           You can accept this person by sending an email to %s or reject \r\n\
           this person by sending an email to %s.\r\n"
          (Colombe.Reverse_path.Encoder.to_string from)
          (Emile.to_string (to_emile t))
          (to_ "accept") (to_ "reject")
      in
      let seq = craft t ~subject ~dsts:t.moderators body in
      let fn moderator =
        let recipients = [ Colombe.Forward_path.Forward_path moderator ] in
        { sender= Some (to_path t); recipients; seq }
      in
      let ms = List.map fn t.moderators in
      let expire_at = Ptime.add_span (Mirage_ptime.now ()) _10d in
      (* NOTE(dinosaure): [Option.get] should be safe. *)
      let expire_at = Option.get expire_at in
      Pending_subscriptions.add path { expire_at } t.pending;
      Pending_subscriptions.trim t.pending;
      Ok (t, [], ms)

let forget_subscription t ~from =
  let fn path = Pending_subscriptions.remove path t.pending in
  Option.iter fn from

let match_mailing_list t parts =
  let name = String.split_on_char '-' (name t) in
  let rec go name' parts' =
    match (name', parts') with
    | [], [] -> Ok []
    | [], command :: rest -> Ok (String.lowercase_ascii command :: rest)
    | x :: name', y :: parts'
      when String.(equal (lowercase_ascii x) (lowercase_ascii y)) ->
        go name' parts'
    | _ ->
        error_msgf
          "The receiver %s does not match the name of the mailing-list %a"
          (String.concat "-" parts) Emile.pp_local t.name
  in
  go name parts

let rec clean_up t =
  let than = Mirage_ptime.now () in
  match Pending_subscriptions.lru t.pending with
  | Some (k, { expire_at }) when Ptime.is_earlier expire_at ~than ->
      Log.debug (fun m ->
          m "Remove %a from pending subscription, (too old)" Colombe.Path.pp k);
      Pending_subscriptions.remove k t.pending;
      clean_up t
  | _ -> ()

let outgoing t ~secret ~from ~rcpt:{ Colombe.Path.local; _ } =
  clean_up t;
  let local = Colombe.Path.Encoder.local_to_string local in
  let parts = String.split_on_char '-' local in
  let* rem = match_mailing_list t parts in
  begin match rem with
  | [] -> forward_outgoing t ~secret
  | _ ->
      Log.warn (fun m ->
          m "Ignoring email from %a" Colombe.Reverse_path.pp from);
      Ok (t, t.counter, [])
  end

let saved t = t.store t; t

let as_moderator t ~from fn =
  if is_moderator ~from t then Ok (fn (), [], [])
  else
    error_msgf "%a is not authorized as a moderator for %a"
      Colombe.Reverse_path.pp from Emile.pp_mailbox (to_emile t)

let incoming t bounces ~secret ~authenticated ~from
    ~rcpt:({ Colombe.Path.local; _ } as rcpt) bstr =
  clean_up t;
  let local = Colombe.Path.Encoder.local_to_string local in
  let parts = String.split_on_char '-' local in
  let* rem = match_mailing_list t parts in
  begin match rem with
  | [] -> forward_incoming t ~from [ Forward_path rcpt ] bstr
  | command :: _ when command <> "return" && not authenticated ->
      error_msgf "Command %S from %a is not authenticated" command
        Colombe.Reverse_path.pp from
  | [ "subscribe" ] -> subscribe t ~from
  | [ "subscribers" ] ->
      let none = false and some = is_subscriber t in
      if Option.fold ~none ~some from then subscribers t ~from
      else Ok (t, [], [])
  | [ "unsubscribe" ] -> (
      match from with
      | Some path when is_subscriber t path ->
          Log.debug (fun m ->
              m "%a unsuscribes to %a" Colombe.Reverse_path.pp from
                Emile.pp_mailbox (to_emile t));
          Ok (saved (remove_subscriber t path), [], [])
      | _ -> Ok (t, [], []))
  | "subscribe" :: "accept" :: rem ->
      let* new_subscriber = decode_verp (String.concat "-" rem) in
      as_moderator t ~from @@ fun () ->
      Pending_subscriptions.remove new_subscriber t.pending;
      Log.debug (fun m ->
          m "New subscriber for %a: %a" Emile.pp_mailbox (to_emile t)
            Colombe.Path.pp new_subscriber);
      saved (add_subscriber t new_subscriber)
  | "subscribe" :: "reject" :: rem ->
      let* new_subscriber = decode_verp (String.concat "-" rem) in
      as_moderator t ~from @@ fun () ->
      Pending_subscriptions.remove new_subscriber t.pending;
      t
  | "return" :: counter :: hash :: rem ->
      let verp = String.concat "-" rem in
      let* counter =
        let none = msgf "Invalid counter" in
        Option.to_result ~none (int_of_string_opt counter)
      in
      let* () =
        let hash' = signature t ~secret ~counter verp in
        if Eqaf.equal (String.lowercase_ascii hash) hash' then Ok ()
        else error_msgf "Invalid signature for a return address"
      in
      let* forward_path = decode_verp verp in
      Option.iter
        (Bounces.signaled_for bounces ~counter)
        (List.find_opt (Colombe.Path.equal forward_path) t.subscribers);
      Ok (t, [], [])
  | "remove" :: rem ->
      let* subscriber = decode_verp (String.concat "-" rem) in
      as_moderator t ~from @@ fun () -> saved (remove_subscriber t subscriber)
  | _ ->
      Log.warn (fun m ->
          m "Ignoring email from %a" Colombe.Reverse_path.pp from);
      Ok (t, [], [])
  end

let domain t = t.domain
let subscribers t = t.subscribers
let with_moderators t moderators = { t with moderators }
let save t = t.store t
