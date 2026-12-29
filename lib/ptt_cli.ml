open Cmdliner

let error_msgf fmt = Fmt.kstr (fun msg -> Error (`Msg msg)) fmt
let output_options = "OUTPUT OPTIONS"

let verbosity =
  let env = Cmd.Env.info "PTT_LOGS" in
  Logs_cli.level ~docs:output_options ~env ()

let renderer =
  let env = Cmd.Env.info "PTT_FMT" in
  Fmt_cli.style_renderer ~docs:output_options ~env ()

let utf_8 =
  let doc = "Allow binaries to emit UTF-8 characters." in
  let env = Cmd.Env.info "PTT_UTF_8" in
  Arg.(value & opt bool true & info [ "with-utf-8" ] ~doc ~env)

let reporter ppf =
  let report src level ~over k msgf =
    let k _ = over (); k () in
    let with_metadata header _tags k ppf fmt =
      Fmt.kpf k ppf
        ("[%a]%a[%a]: " ^^ fmt ^^ "\n%!")
        Fmt.(styled `Cyan int)
        (Stdlib.Domain.self () :> int)
        Logs_fmt.pp_header (level, header)
        Fmt.(styled `Magenta string)
        (Logs.Src.name src)
    in
    msgf @@ fun ?header ?tags fmt -> with_metadata header tags k ppf fmt
  in
  { Logs.report }

let setup_logs utf_8 style_renderer level =
  Fmt_tty.setup_std_outputs ~utf_8 ?style_renderer ();
  Logs.set_level level;
  Logs.set_reporter (reporter Fmt.stderr);
  Option.is_none level

let setup_logs = Term.(const setup_logs $ utf_8 $ renderer $ verbosity)

let domain =
  let parser = Colombe.Domain.of_string in
  let pp = Fmt.of_to_string Colombe.Domain.to_string in
  Arg.conv (parser, pp) ~docv:"DOMAIN"

let domain =
  let doc = "The domain of the SMTP server." in
  let open Arg in
  required & opt (some domain) None & info [ "domain" ] ~doc ~docv:"DOMAIN"

let email =
  let parser str =
    Result.map Colombe_emile.to_path (Emile.of_string str)
    |> Result.map_error (fun err -> `Msg (Fmt.str "%a" Emile.pp_error err))
  in
  Arg.conv (parser, Colombe.Path.pp) ~docv:"EMAIL"

let local_of_string str =
  Angstrom.parse_string ~consume:All Colombe.Path.Decoder.local_part str
  |> Result.map_error (fun _ ->
      `Msg (Fmt.str "Invalid local-part (according RFC 5321): %S" str))

let image ~doc check =
  let parser str = Result.bind (Fpath.of_string str) (check str) in
  let open Arg in
  required
  & pos 0 (some (conv (parser, Fpath.pp))) None
  & info [] ~doc ~docv:"IMAGE"

let new_image =
  image ~doc:"The FAT32 image used by the unikernel." @@ fun str filepath ->
  if Sys.file_exists str then error_msgf "%s already exists" str
  else Ok filepath

let image =
  image ~doc:"The FAT32 image used by unikernels." @@ fun str filepath ->
  if Sys.file_exists str && Sys.is_regular_file str then Ok filepath
  else error_msgf "%s does not exist" str

let total_sectors =
  let doc = "The total number of sectors (512 bytes per each)." in
  let open Arg in
  value & opt int 2048 & info [ "s"; "sectors" ] ~doc ~docv:"NUMBER"

let moderators =
  let doc = "Moderators of the given mailing list." in
  let open Arg in
  non_empty & opt_all email [] & info [ "m"; "moderator" ] ~doc ~docv:"EMAIL"

let moderator =
  let doc = "The email of the moderator." in
  let open Arg in
  required & pos 2 (some email) None & info [] ~doc ~docv:"EMAIL"

let subscribers =
  let doc = "Subscribers of the given mailing list." in
  let open Arg in
  value & opt_all email [] & info [ "s"; "subscriber" ] ~doc ~docv:"EMAIL"

let mailing_list =
  let doc = "The name of the mailing list." in
  let parser str = Result.map Colombe_emile.of_local (local_of_string str) in
  let pp =
    let to_string local =
      Colombe.Path.Encoder.local_to_string (Colombe_emile.to_local local)
    in
    Fmt.using to_string Fmt.string
  in
  let open Arg in
  required & pos 1 (some (conv (parser, pp))) None & info [] ~doc ~docv:"NAME"

let account =
  let doc = "The name of the account (the local part of the email address)." in
  let parser str =
    let str = String.lowercase_ascii str in
    match local_of_string str with
    | Ok _ when not (String.contains str '+') -> Ok str
    | _ -> error_msgf "Invalid account name: %S" str
  in
  let open Arg in
  required
  & pos 1 (some (conv (parser, Fmt.string))) None
  & info [] ~doc ~docv:"NAME"

let targets =
  let doc = "A real email address to which incoming emails are forwarded." in
  let open Arg in
  value & opt_all email [] & info [ "t"; "target" ] ~doc ~docv:"EMAIL"

let max_ttl =
  let doc = "The maximum lifetime of an ephemeral address (in days)." in
  let days =
    let open Arg in
    value & opt int 30 & info [ "max-ttl" ] ~doc ~docv:"DAYS"
  in
  Term.map (fun n -> Ptime.Span.of_int_s (n * 86400)) days

let corpus name ~of_ =
  let doc =
    Fmt.str
      "A file (an email or a mbox) or a directory (such as a maildir) of %s."
      of_
  in
  let open Arg in
  value & opt_all file [] & info [ name ] ~doc ~docv:"PATH"

let emails =
  let doc = "Emails to classify (files, mboxes or directories)." in
  let open Arg in
  non_empty & pos_right 0 file [] & info [] ~doc ~docv:"PATH"
