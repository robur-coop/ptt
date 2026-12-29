type t

val create : unit -> t
val until : t -> now:Ptime.t -> Colombe.Domain.t -> Ptime.t option
val refused : t -> now:Ptime.t -> Colombe.Domain.t -> unit
val accepted : t -> Colombe.Domain.t -> unit
