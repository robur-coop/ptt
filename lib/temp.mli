type 'fs t

type entry = {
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

val create :
     info:Facteur.info
  -> ?store:('fs t -> unit)
  -> Facteur.t
  -> Ptt.resolver
  -> 'fs
  -> 'fs action
  -> Bounces.t
  -> 'fs t

val json :
     info:Facteur.info
  -> ?store:('fs t -> unit)
  -> Facteur.t
  -> Ptt.resolver
  -> 'fs
  -> 'fs action
  -> Bounces.t
  -> 'fs t Jsont.t

val list : entry list Jsont.t

val add_new_failure :
     'fs t
  -> counter:int
  -> from:Colombe.Path.t
  -> Colombe.Path.t
  -> string
  -> unit
(** [add_new_failure ~counter ~from to email] adds the given [email] to our
    temporary directory to resend it later. *)

val daemon : 'fs t -> unit
(** [daemon t] creates a background task which retries to send emails available
    into our temporary directory. These emails can be added via
    {!val:add_new_failure} and a timer is armed to resend these emails. *)
