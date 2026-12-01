let install =
  {text|bin: [
  "nec.hvt"
  "lipap.hvt"
  "ptt" {"immuable"}
]
|text}

let () =
  match Sys.argv with
  | [| _; "lipap" |] -> print_string {text|bin: [
  "lipap.hvt"
]|text}
  | [| _; "nec" |] -> print_string {text|bin: [
  "nec.hvt"
]|text}
  | _ -> print_string install
