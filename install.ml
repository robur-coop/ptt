let install =
  {text|bin: [
  "nec.hvt"
  "nec.hvt.debug" {"../nec.hvt.debug"}
  "lipap.hvt"
  "lipap.hvt.debug" {"../lipap.hvt.debug"}
  "elit.hvt"
  "ptt" {"ptt"}
]
|text}

let () =
  match Sys.argv with
  | [| _; "lipap" |] -> print_string {text|bin: [
  "lipap.hvt"
  "lipap.hvt.debug" {"../lipap.hvt.debug"}
]|text}
  | [| _; "nec" |] -> print_string {text|bin: [
  "nec.hvt"
  "nec.hvt.debug" {"../nec.hvt.debug"}
]|text}
  | _ -> print_string install
