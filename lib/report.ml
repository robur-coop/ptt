let crlf = "\r\n"
let unlines = String.concat crlf
let printable = String.map (function ' ' .. '~' as chr -> chr | _ -> ' ')

let lines_of_error : Facteur.error -> string list = function
  | `Protocol (`Unexpected_response (code, [])) -> [ string_of_int code ]
  | `Protocol (`Unexpected_response (code, txts)) ->
      List.map (fun txt -> Fmt.str "%d %s" code (printable txt)) txts
  | err -> [ printable (Fmt.str "%a" Facteur.pp_error err) ]

let status : Facteur.error -> string = function
  | `Protocol (`Unexpected_response (code, txts)) -> (
      let default = Fmt.str "%d.0.0" (code / 100) in
      let fn a b c = Fmt.str "%d.%d.%d" a b c in
      match txts with
      | txt :: _ ->
          let status = Scanf.sscanf_opt txt "%1u.%3u.%3u" fn in
          Option.value ~default status
      | [] -> default)
  | _ -> "5.0.0"

let find ~sub ?(from = 0) str =
  let len = String.length sub in
  let max = String.length str - len in
  let rec go idx =
    if idx > max then None
    else
      match String.index_from_opt str idx sub.[0] with
      | Some idx when idx <= max ->
          if String.equal (String.sub str idx len) sub then Some idx
          else go (idx + 1)
      | _ -> None
  in
  go from

let _64k = 0x10000

let headers email =
  let stop =
    match find ~sub:"\r\n\r\n" email with
    | Some idx -> idx + 2
    | None -> String.length email
  in
  if stop <= _64k then String.sub email 0 stop
  else
    match String.rindex_from_opt email (_64k - 1) '\n' with
    | Some idx -> String.sub email 0 (idx + 1)
    | None -> ""

let is_folded line = line <> "" && (line.[0] = ' ' || line.[0] = '\t')

let summary ~names headers =
  let is_wanted line =
    match String.index_opt line ':' with
    | Some idx ->
        let name = String.sub line 0 idx in
        List.mem (String.lowercase_ascii (String.trim name)) names
    | None -> false
  in
  let fn (wanted, acc) line =
    let wanted = if is_folded line then wanted else is_wanted line in
    (wanted, if wanted then printable (String.trim line) :: acc else acc)
  in
  let lines = String.split_on_char '\n' headers in
  List.rev (snd (List.fold_left fn (false, []) lines))

let is_spam headers =
  Option.is_some (find ~sub:"\r\nX-Spam: yes" (crlf ^ headers))

let first = "Message-ID: <report-"
let description = "Content-Description: Undelivered email"

let full =
  unlines
    [
      description; "Content-Type: message/rfc822"
    ; "Content-Transfer-Encoding: 8bit"; ""; ""
    ]

let short =
  unlines
    [
      description; "Content-Type: text/rfc822-headers"
    ; "Content-Transfer-Encoding: 8bit"; ""; ""
    ]

let daemon domain =
  { Colombe.Path.local= `Dot_string [ "mailer-daemon" ]; domain; rest= [] }

let path { Colombe.Path.local; domain; _ } =
  Fmt.str "%s@%s"
    (Colombe.Path.Encoder.local_to_string local)
    (Colombe.Domain.to_string domain)

let make ~uid ~date ~max ~domain ~to_ failures email =
  let from = daemon domain in
  let domain = Colombe.Domain.to_string domain in
  let date = Prettym.to_string ~new_line:crlf Mrmime.Date.Encoder.date date in
  let boundary = Fmt.str "report-%s" uid in
  let headers = headers email in
  let explain (recipient, err) =
    let fn line = "    " ^ line in
    ("  " ^ path recipient) :: List.map fn (lines_of_error err)
  in
  let status (recipient, err) =
    let kind =
      match err with
      | `Protocol (`Unexpected_response _) -> "smtp"
      | _ -> "x-ptt"
    in
    [
      Fmt.str "Final-Recipient: rfc822; %s" (path recipient); "Action: failed"
    ; Fmt.str "Status: %s" (status err)
    ; Fmt.str "Diagnostic-Code: %s; %s" kind
        (String.concat "\r\n " (lines_of_error err)); ""
    ]
  in
  let before =
    unlines
    @@ [
         Fmt.str "%s%s@%s>" first uid domain; Fmt.str "Date: %s" date
       ; Fmt.str "From: Mail Delivery System <%s>" (path from)
       ; Fmt.str "To: %s" (String.concat ",\r\n " (List.map path to_))
       ; "Subject: Undelivered email"; "Auto-Submitted: auto-generated"
       ; "MIME-Version: 1.0"
       ; "Content-Type: multipart/report; report-type=delivery-status;"
       ; Fmt.str " boundary=\"%s\"" boundary; ""; "--" ^ boundary
       ; "Content-Type: text/plain; charset=utf-8"; ""
       ; "This email can not be delivered:"; ""
       ]
    @ List.map
        (fun line -> "  " ^ line)
        (summary ~names:[ "from"; "to"; "subject"; "date" ] headers)
    @ [ ""; "The recipients (and the reasons) are:"; "" ]
    @ List.concat_map explain failures
    @ [
        ""
      ; "The email (or only its header, if it is a spam or if it is too big)"
      ; "is attached."; ""; "--" ^ boundary
      ; "Content-Type: message/delivery-status"; ""
      ; Fmt.str "Reporting-MTA: dns; %s" domain; ""
      ]
    @ List.concat_map status failures
    @ [ "--" ^ boundary; "" ]
  in
  let is_big = String.length before + String.length email + _64k > max in
  String.concat ""
    [
      before
    ; (if is_spam headers || is_big then short ^ headers else full ^ email)
    ; crlf; "--"; boundary; "--"; crlf
    ]

let craft ~info:{ Ptt.domain; zone; size; _ } ~to_ failures email =
  let uid = Ohex.encode (Mirage_crypto_rng.generate 16) in
  let date = Mrmime.Date.of_ptime ~zone (Mirage_ptime.now ()) in
  make ~uid ~date ~max:size ~domain ~to_ failures email

let shorten report =
  let ( let* ) = Option.bind in
  let* start =
    if String.starts_with ~prefix:first report then Some 0
    else Option.map (( + ) 2) (find ~sub:(crlf ^ first) report)
  in
  let* stop = find ~from:start ~sub:(crlf ^ full) report in
  let stop = stop + 2 in
  let prefix = "report-" in
  let* idx = find ~from:start ~sub:("boundary=\"" ^ prefix) report in
  let idx = idx + 10 in
  let* close = String.index_from_opt report idx '"' in
  let boundary = String.sub report idx (close - idx) in
  let off = stop + String.length full in
  let email = String.sub report off (String.length report - off) in
  String.concat ""
    [
      String.sub report start (stop - start); short; headers email; crlf; "--"
    ; boundary; "--"; crlf
    ]
  |> Option.some
