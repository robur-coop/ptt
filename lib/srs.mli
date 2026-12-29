(** Sender Rewriting Scheme (SRS0).

    When we forward an email, we rewrite its reverse-path from [foo@example.com]
    to [SRS0=HHHH=TT=example.com=foo@our-domain] so that the SPF verification of
    the final recipient succeeds. A bounce to such address can be decoded to
    retrieve the original sender. [HHHH] is a truncated HMAC-SHA1 of the
    timestamp and the original address and [TT] is the timestamp (in days,
    modulo 1024) of the rewriting. *)

val encode :
     secret:string
  -> now:Ptime.t
  -> Colombe.Domain.t
  -> Colombe.Path.t
  -> Colombe.Path.t

val decode :
     ?max_age:int
  -> secret:string
  -> now:Ptime.t
  -> Colombe.Path.t
  -> (Colombe.Path.t, [> `Msg of string ]) result

val is_srs : Colombe.Path.t -> bool
