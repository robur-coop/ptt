(** Facteur - Email delivery over SMTP.

    This module provides high-level functions for sending emails via SMTP with
    STARTTLS support. It handles MX record resolution, connection pooling, and
    failover across multiple mail exchangers ordered by preference. *)

module Aggregate = Aggregate
module Pause = Pause

(** {1 Types} *)

type info = {
    domain: Colombe.Domain.t
  ; tls: Tls.Config.client option
  ; timeout: int option
}
(** Sender information. [domain] is the domain announced during the SMTP [EHLO]
    handshake. [tls] is the optional TLS client configuration used for STARTTLS
    negotiation. [timeout] is how long (in nanoseconds) we wait for a SMTP
    server which does not respond. *)

type buffers = bytes * bytes * (char, Bigarray.int8_unsigned_elt) Ke.Rke.t
(** Internal buffers used for SMTP encoder, decoder, and queue. Managed through
    a {!Cattery} pool to avoid repeated allocation. *)

type t = {
    he: Mnet_happy_eyeballs.t
  ; pool: buffers Cattery.t
  ; pause: Pause.t option
}
(** The sending context. [he] is the Happy Eyeballs connection manager and
    [pool] is a bounded pool of reusable {!buffers}. [pause] permits to us to
    delay some messages if we received a [421] (Rate Limit) code from the
    destination domain. *)

type error = [ `Msg of string | Sendmail_with_starttls.error ]
(** The type of errors. Either a human-readable message or a lower-level
    SMTP/STARTTLS protocol error. *)

val pp_error : error Fmt.t
(** Pretty-printer for {!type:error}. *)

val is_temporary : error -> bool
(** [is_temporary err] is [true] if it makes sense to try to send the email
    again later (the server is unreachable, it replied with a 4xx code, etc.).
*)

val paused_until : t -> Colombe.Domain.t -> Ptime.t option
(** [paused_until t domain] is when we can send emails to [domain] again, if it
    asked us to wait. *)

(** {1 Emails} *)

type email = (string * int * int) Flux.stream Seq.t
(** An email which can be sent several times: a delivery (or an attempt with
    another MX) consumes one stream. Lines which start with a dot must {b not}
    be escaped: it is done by [colombe]. *)

val of_string : string -> email
(** [of_string str] is the email [str]. It does not copy [str], regardless of
    the number of deliveries: it should be preferred when the email is already
    in memory. *)

val of_streams : string Flux.stream Seq.t -> email
(** [of_streams seq] is an email produced by [seq], which must be infinite (see
    {!Seq.forever}). Each delivery can keep a copy of the whole email. *)

(** {1 Sending functions} *)

val sendmail :
     t
  -> info:info
  -> Ptt.resolver
  -> from:Colombe.Reverse_path.t
  -> Colombe.Forward_path.t list
  -> email
  -> (Aggregate.destination * error) list
(** [sendmail t ~info resolver ~from recipients email] sends [email] from [from]
    to [recipients]. Recipients are grouped by destination domain and each group
    is delivered concurrently via {!Miou.async}. The mail exchangers for each
    domain are resolved through [resolver] and tried in order of MX preference.

    Returns a list of [(destination, error)] pairs for each destination group
    that failed. An empty list means all deliveries succeeded.

    @raise Invalid_argument if [recipients] is empty. *)

val many :
     t
  -> info:info
  -> Ptt.resolver
  -> destination:Colombe.Domain.t
  -> (Colombe.Reverse_path.t * Colombe.Forward_path.t) list
  -> email
  -> ( (Colombe.Reverse_path.t * Colombe.Forward_path.t * (unit, error) result)
       list
     , error )
     result
(** [many t ~info resolver ~destination txs email] sends multiple transactions
    [txs] to the same [destination] domain within a single SMTP session. Each
    transaction is a [(from, recipients)] pair.

    Returns [Ok results] where each element indicates the success or failure of
    the corresponding transaction, or [Error _] if no MX server could be reached
    at all. MX servers are tried in order of preference with failover.

    @raise Invalid_argument if [txs] is empty.
    @raise Invalid_argument
      if any recipient in [txs] has a domain that does not match [destination].
*)

val broadcast :
     ?max:int
  -> ?transactions:int
  -> t
  -> info:info
  -> Ptt.resolver
  -> (Colombe.Reverse_path.t * Colombe.Forward_path.t) list
  -> email
  -> (Colombe.Reverse_path.t * Colombe.Forward_path.t * (unit, error) result)
     list
(** [broadcast t ~info resolver txs email] sends [email] for each transaction
    [(from, recipient)] of [txs]. Transactions are grouped by destination
    domain, see {!many}: a connection is used for at most [transactions] (50 by
    default) transactions.

    Returns the result of {b every} transaction (the order is not specified). If
    a connection fails, its remaining transactions are errors. An exception is
    reported as an error too. *)
