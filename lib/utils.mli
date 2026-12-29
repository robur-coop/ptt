type error =
  [ Dmarc.Verify.error
  | `Invalid_email
  | `Not_enough
  | `Invalid_domain_key of Arc.t
  | `Missing_authentication_results ]

val pp_error : error Fmt.t

val dkim :
     key:Dkim.key
  -> Dkim.unsigned Dkim.t
  -> (string, (Dkim.signed Dkim.t, [> error ]) result) Flux.sink

type field = Mrmime.Field_name.t * Unstrctrd.t

val headers : (string, (field list, [> error ]) result) Flux.sink

type dmarc = Dmarc.Verify.info

val dmarc :
  ctx:Uspf.ctx -> Mnet_dns.t -> (string, (dmarc, [> error ]) result) Flux.sink

val chain :
  Mnet_dns.t -> (string, (Arc.Verify.chain, [> error ]) result) Flux.sink

val arc :
     seal:Arc.Sign.seal
  -> msgsig:Dkim.unsigned Dkim.t
  -> receiver:Emile.domain
  -> ?results:Arc.Sign.user's_results
  -> Arc.key * Arc.key option
  -> [ `Verified of Arc.Verify.chain | `Unverified of Arc.Sign.user's_chain ]
  -> (string, (Arc.Sign.set, [> error ]) result) Flux.sink

val to_string : (string, string) Flux.sink
val to_bstr : (string, Bstr.t) Flux.sink
val save_into : Bstr.t -> (string, Bstr.t) Flux.sink
val from_bstr : Bstr.t -> string Flux.source
val chain_from_headers : field list -> Arc.Sign.user's_chain
val aresults : receiver:Emile.domain -> Prettym.ppf -> dmarc -> Prettym.ppf
val last_arc_set : field list -> int
val receiver : info:Ptt.info -> Emile.domain
val static : Ipaddr.t -> Ptt.resolver
val resolver_from_dns : Mnet_dns.t -> Ptt.resolver
val spf : peer:Ipaddr.t -> Ptt.email -> Uspf.ctx
val is_forged : dmarc -> bool

type verdict =
  [ `Ok | `Requested_action_not_taken of [ `Temporary | `Permanent ] ]

val temporary : verdict
val permanent : verdict

type ('a, 'm) receive =
     'a
  -> 'm Miou.Computation.t * Ptt.oc
  -> string Flux.Bqueue.c
  -> (unit, string) result

type 'm handler = 'm -> string Flux.stream -> verdict

val serve :
     pool:'a Cattery.t
  -> peer:Ipaddr.t * int
  -> ('a, 'm) receive
  -> 'm handler
  -> unit
