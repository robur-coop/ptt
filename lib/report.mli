val daemon : Colombe.Domain.t -> Colombe.Path.t

val make :
     uid:string
  -> date:Mrmime.Date.t
  -> max:int
  -> domain:Colombe.Domain.t
  -> to_:Colombe.Path.t list
  -> (Colombe.Path.t * Facteur.error) list
  -> string
  -> string

val craft :
     info:Ptt.info
  -> to_:Colombe.Path.t list
  -> (Colombe.Path.t * Facteur.error) list
  -> string
  -> string

val shorten : string -> string option
