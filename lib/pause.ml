type pause = { until: Ptime.t; span: int }
type t = (string, pause) Hashtbl.t

let _15m = 900
let _4h = 14_400
let _1d = 86_400
let create () = Hashtbl.create 0x10
let key domain = String.lowercase_ascii (Colombe.Domain.to_string domain)

let add t span =
  Option.value ~default:Ptime.max (Ptime.add_span t (Ptime.Span.of_int_s span))

let until t ~now domain =
  match Hashtbl.find_opt t (key domain) with
  | Some { until; _ } when Ptime.is_later until ~than:now -> Some until
  | _ -> None

let refused t ~now domain =
  let keep _ ({ until; _ } as pause) =
    if Ptime.is_later (add until _1d) ~than:now then Some pause else None
  in
  Hashtbl.filter_map_inplace keep t;
  let start span =
    Hashtbl.replace t (key domain) { until= add now span; span }
  in
  match Hashtbl.find_opt t (key domain) with
  | None -> start _15m
  | Some { until; _ } when Ptime.is_later until ~than:now -> ()
  | Some { span; _ } -> start (Int.min _4h (2 * span))

let accepted t domain = Hashtbl.remove t (key domain)
