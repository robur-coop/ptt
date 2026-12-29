let error_msgf fmt = Fmt.kstr (fun msg -> Error (`Msg msg)) fmt
let ( let* ) = Result.bind
let base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
let precision = 1024

let days now =
  let d, _ = Ptime.Span.to_d_ps (Ptime.to_span now) in
  d mod precision

let timestamp now =
  let d = days now in
  let str = Bytes.create 2 in
  Bytes.set str 0 base32.[d lsr 5];
  Bytes.set str 1 base32.[d land 31];
  Bytes.unsafe_to_string str

let timestamp_of_string str =
  let fn chr = String.index_opt base32 (Char.uppercase_ascii chr) in
  if String.length str <> 2 then None
  else
    match (fn str.[0], fn str.[1]) with
    | Some a, Some b -> Some ((a lsl 5) lor b)
    | _ -> None

let hash ~secret ts domain local =
  (* Some MTAs lowercase the local-part, so the hash is case-insensitive. *)
  let str = String.lowercase_ascii (String.concat "" [ ts; domain; local ]) in
  let hmac = Digestif.SHA1.(to_raw_string (hmac_string ~key:secret str)) in
  let b64 = Base64.encode_string ~pad:false hmac in
  String.sub b64 0 4

let local_to_string = Colombe.Path.Encoder.local_to_string

(* NOTE(dinosaure): the SRS address may contain characters which are not
   allowed in a dot-string (for instance when the original address is a quoted
   string). In that case, we produce a quoted string. *)
let local_of_string str =
  match
    Angstrom.parse_string ~consume:All Colombe.Path.Decoder.local_part str
  with
  | Ok local -> local
  | Error _ -> `String str

let encode ~secret ~now domain (path : Colombe.Path.t) =
  let ts = timestamp now in
  let local = local_to_string path.local in
  let odomain = Colombe.Domain.to_string path.domain in
  let hh = hash ~secret ts odomain local in
  let srs = String.concat "=" [ "SRS0"; hh; ts; odomain; local ] in
  { Colombe.Path.local= local_of_string srs; domain; rest= [] }

let is_srs (path : Colombe.Path.t) =
  let local = local_to_string path.local in
  String.length local > 5
  && String.uppercase_ascii (String.sub local 0 5) = "SRS0="

let split ~n chr str =
  let rec go acc n idx =
    if n = 0 then List.rev (String.sub str idx (String.length str - idx) :: acc)
    else
      match String.index_from_opt str idx chr with
      | Some idx' ->
          go (String.sub str idx (idx' - idx) :: acc) (n - 1) (idx' + 1)
      | None -> List.rev (String.sub str idx (String.length str - idx) :: acc)
  in
  go [] n 0

let decode ?(max_age = 21) ~secret ~now (path : Colombe.Path.t) =
  let local = local_to_string path.local in
  match split ~n:4 '=' local with
  | [ srs0; hh; ts; odomain; olocal ] when String.uppercase_ascii srs0 = "SRS0"
    -> (
      let hh' = hash ~secret ts odomain olocal in
      if
        not
          (Eqaf.equal (String.lowercase_ascii hh) (String.lowercase_ascii hh'))
      then error_msgf "Invalid SRS hash"
      else
        match timestamp_of_string ts with
        | None -> error_msgf "Invalid SRS timestamp"
        | Some then_ ->
            let age = (days now - then_ + precision) mod precision in
            if age > max_age then error_msgf "Expired SRS address"
            else
              let* domain =
                Colombe.Domain.of_string odomain
                |> Result.map_error (fun (`Msg msg) -> `Msg msg)
              in
              Ok
                { Colombe.Path.local= local_of_string olocal; domain; rest= [] }
      )
  | _ -> error_msgf "Not a SRS0 address"
