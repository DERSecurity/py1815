# Design

Why this library is shaped the way it is. Decisions are numbered so they can be referred to and
argued with.

## Scope

An outstation, targeting DNP3 Subset Level 2 over TCP and TLS. Serial is out of scope; a master
is out of scope. Both could be added, and neither is needed by what this was built for.

**Where Level 2 and the IEEE 1815.2 DER profile disagree, the profile wins and the divergence
is named.** They are not fully compatible targets. Floating-point analog inputs are not Level 2
objects, and the profile permits them by agreement between master and outstation rather than
requiring them. Control objects are sharper still: 32-bit analog outputs exceed Level 2, and a
50 kW real power value overflows a 16-bit point, so the profile cannot be served inside Level 2
once controls are in scope. Level 2 is therefore the floor, and every object served above it
belongs in the device profile document as an agreed extension.

**The DER is out of scope.** The library carries the profile's points and what the profile
says of the points themselves. What a DER does with them is not here: the DER functions of
IEEE 1815.2 clause 6, the following of a curve (6.1.3), schedules, ramps, reversion timeouts
and ride-through are the behavior of a device, and a caller binds the points to whatever has
that behavior, a DER simulator or the device itself. The simulated DER shipped here answers
to a few functions so that the points can be seen working, and is deliberately no more than
that. Growing it into a model of a DER would put a second, weaker implementation of DER
behavior beside every real one this library is bound to.

## Decisions

**D1 -- Pure Python, standard library only.** No native extension, no bindings, no compiled
dependency. *Trade-off:* more code to own and slower than a compiled stack, against running
anywhere CPython runs -- including embedded targets with no toolchain -- and upgrading with the
interpreter instead of waiting for a wheel.

**D2 -- Integer analog variations are the baseline; floating point is offered by agreement.**
Floating-point analog inputs are not Level 2 objects, and per the rules of DNP3 any device
supporting them must support the integer variations as well. *Trade-off:* both representations
are implemented rather than one, against a default the profile does not permit.
**D112** replaces the floating-point half: the floating-point variations are Level 4 objects.

**D3 -- A value that does not fit its variation saturates and sets `OVER_RANGE`,** keeping the
other quality bits. *Trade-off:* the master reads a clipped number, against either failing an
entire response because one point moved or wrapping the value, which would report a large export
as a large import. Non-finite values are handled before saturation: a NaN encodes as zero with
`ONLINE` cleared and `REFERENCE_ERR` set, since there is no wire representation of "no number",
and an infinity saturates like any other magnitude that does not fit.

**D4 -- Quality travels in the flag octet, and timestamps are the source's.** A point whose
device has gone unreachable keeps its last value with `ONLINE` cleared and `COMM_LOST` set,
rather than disappearing or reading as zero. A consumer must be able to tell a fresh reading
from a retained one, and arrival time cannot tell it.

**D5 -- The packed binary variation is not offered.** It carries no quality octet, so an
unreachable device would read as a device reporting `false`.

**D6 -- The library does not embed a point map and does not scale values.** It defines the map
format and reads a table supplied by the caller. *Trade-off:* one more step for a deployment
that only wants the standard map, against a library whose runtime holds no table it would have
to license. The IEEE 1815.2 point tables are distributed without charge, but under terms that
forbid redistributing them in any form, so the repository carries the extractor that reads them
and not the file it produces; the predecessor profile's tables are published by EPRI under a
license that permits redistribution with notice. The runtime treats both the same way, as data a
caller loads.

**D7 -- One active master association at a time.** Event buffers, confirmation state and
unsolicited retry ownership belong to an association, not to a socket. A new connection from an
authorized peer displaces the existing one rather than joining it, because the common cause is a
master whose socket died without a FIN, and refusing the new connection would leave the
outstation unreachable until a timeout it cannot observe. *Trade-off:* two masters cannot read
the same outstation concurrently; run two outstations for that.

**D8 -- TLS requires an explicit peer allow-list,** by subject name or certificate fingerprint,
and the listener refuses to start without one. Trusting a CA alone authenticates every
certificate that CA ever issued, and the DNP3 link address arrives inside the protocol from
whoever connected, so it identifies rather than authorizes. The check runs immediately after the
handshake and before any session is admitted, because under D7 an admitted connection displaces
the active one.

**D9 -- What is refused is refused out loud.** A function this outstation does not implement
receives a response carrying `FUNC_NOT_SUPPORTED` rather than silence, because a master that
times out learns nothing and retries. A control sent to an outstation with no outputs is
refused out loud too, with the indication **D53** chooses for it.

The exceptions are the function codes the standard defines as taking no reply. IEEE 1815-2012
Table 4-2 describes each as "same as function code N but outstation shall not send a response":
`DIRECT OPERATE NO ACK` (0x06), `IMMEDIATE FREEZE NO ACK` (0x08), `FREEZE AND CLEAR NO ACK`
(0x0A), `FREEZE AT TIME NO ACK` (0x0C) and `AUTHENTICATION REQUEST NO ACK` (0x21). Each is
dropped without execution and reported in the log. The obligation is on the function code rather
than on whether this outstation implements what was asked, so refusing one out loud would send a
fragment to a master that is not listening for it.

Stating the exception separately matters twice over. A refusal contract written only in terms of
returned statuses leaves the functions that return nothing as the ones an implementation could
execute by omission. And a contract that names one of them leaves the other four looking like
ordinary refusals -- which is exactly what they were until the interoperability sweep walked the
function code space and found them answering.

**D10 -- Controls reach the device through a synchronous `ControlProvider`,** mirroring
`ReadProvider`. The session stays synchronous, so it keeps doing no I/O and stays pinned against
literal frames.

This is conformant rather than a compromise, which is worth saying because it reads like one. The
standard defines `SUCCESS` as "accepted, initiated, or queued" -- queuing is one of the things
success means. A provider that hands the control to a device thread and returns is answering
correctly. What it must not do is block: a device round-trip inside the window a master is timing
is a protocol timeout waiting to happen, which is why `ReadProvider` is synchronous too.

**D11 -- Select state lives in the session, not in the provider.** Selecting is protocol
bookkeeping: the provider is asked whether it *could* operate, and the session remembers that it
said yes. A provider written by a caller should not have to reimplement matching and expiry to be
conformant, and under D7 there is one association, so there is exactly one select to track.

**D12 -- A select is invalidated by anything that makes it ambiguous.** It expires after a
configurable timeout, ten seconds by default; it is consumed by the operate that matches it and
left alone by one that does not, since a master that sent the wrong operate still holds the
reservation it was granted; a second select replaces the first; and `connection_reset` discards
it, because a reservation held for an operate on a socket that died must not be honored over the
connection that replaced it.

Any fragment other than the operate that spends it also ends the exchange it belongs to. Two
mechanisms enforce that rather than one: the operate has to arrive on the sequence after the
select, *and* an intervening fragment clears the selection. Either alone leaves a gap. The
sequence rule binds only a master that numbers its requests in order, and a master that reuses a
number walks through it to an operate the outstation never granted; the clearing rule covers
whatever a master sends under any numbering at all.

The clearing is decided on the function code octet, above every other branch, because siting it
lower is what let the refusals, the functions that answer nothing, and the unreadable fragments
hold a reservation open across traffic the master had plainly moved on from. Deciding it there
also means a fragment too damaged to parse clears the selection -- the opposite of what damage
does to a held event response, and deliberately. Replaying a response costs nothing if the guess
is wrong, while holding a control reservation open through noise can authorize an operate the
master never selected.

Two fragments are excluded. An OPERATE, because spending a select is what it is for, and because
a damaged one is the corrupted retransmission a reservation is worth keeping for. And a CONFIRM,
because it is not a request: it is the second half of an exchange this outstation started, and it
carries the sequence of the response it acknowledges rather than a new one, so a master may
legitimately confirm an earlier read between its select and its operate.

**D13 -- The control point map belongs to the caller, as with reads.** Under D6 this library does
not know that index 7 is a power setpoint, and it does not scale. A control arrives at the
provider as an index, a decoded object and the function that carried it.

**D14 -- A complete control is answered per object, echoed in request order.** A request naming
four points where one is unsupported returns four objects with three successes and one
`NOT_SUPPORTED`, not a single refusal for the fragment. The echo is of the request rather than a
tidier version of it: the objects come back as they arrived, two headers naming the same group
are answered with two headers, and each header keeps the qualifier it arrived under. A request
sent with sixteen-bit indices is echoed with sixteen-bit indices however small they are; an
echo narrowed to eight is one a master comparing it against its request rejects, having
executed the control.

That last part is why the decoders keep raw octets rather than rebuilding from parsed fields.
`struct` does not round-trip every bit pattern a float variation can carry -- unpacking the
signaling NaN `0x7f800001` and packing the result yields `0x7fc00001` -- so an echo built from
parsed values would return octets the master did not send.

**D15 -- A request that does not parse is refused at the fragment, not per object.** A truncated
body, a count that disagrees with the octets present, or an index width that contradicts the
qualifier may leave no complete object to echo, and a status has to be attached to something.
Those produce a null response carrying `PARAM_ERROR`. An object that parses completely and is then
invalid is echoed with `FORMAT_ERROR` under D14.

**D16 -- A select arms the request it received, not the objects that succeeded.** A four-point
select can return three successes and one refusal, which a master meets on any map with a
read-only index. The operate it sends next is the request it already sent, so matching against the
subset it was never told about would reject its own unchanged request. Each object is answered on
its merits again at operate, so an index that failed at select fails again, and no subset
bookkeeping exists to get wrong.

Matching compares the object octets rather than the decoded objects. That is exact, which the
standard requires, and it sidesteps float equality: two NaN setpoints never compare equal, so a
select carrying one could otherwise never be operated at all. The header boundary is deliberately
excluded -- it is framing rather than instruction, and an operate carrying the same objects under
a different boundary is still asking for the same points to move.

Two limits on that, both found after the first implementation and both places where arming the
request received was too generous rather than too strict.

**A select that selected nothing arms nothing.** The reasoning above -- that the master will
resend what it sent -- only holds while there is an operate the select could authorize. Where
every object came back refused there is none, and arming it would let a point the outstation
declined to select be executed by the operate that followed. One success is enough; the refused
objects are answered on their own merits again at operate.

**The operate has to be the request after the select.** Matching on the objects and the clock let
a selection outlive whatever came between: a select, a read, then an operate carrying the same
objects would execute on the strength of a selection the master had already moved on from. The
application sequence the select arrived under is recorded, the operate must carry the next one,
and any other request in between discards the selection outright. Both, because either alone
leaves a gap -- a sequence can line up across an intervening request, and a master can skip
sequences without sending one.


**D17 -- The caller owns the buffers and records into them; the session never does.** The caller
constructs `EventBuffers`, records into it as its device polls, and hands it to `Session`, which
calls `peek`, `overflowed`, `classes_with_events` and `overflow_generation`, and -- on a
confirmation -- `drop` and `clear_overflow`. The two read alongside `overflowed` are what the
indication bits are derived from and what keeps a later loss from being cleared by an earlier
acknowledgement; naming a shorter list would imply a narrower dependency than there is.

The session's only writes are those two, and both are a master acknowledging what it was sent. An
earlier wording of this decision said the session only reads, which stopped being true when
confirmation landed and survived in a docstring until review caught it.

Recording cannot happen inside a request. A deadband is measured against the last value *reported*,
not the previous reading, so it needs history between requests rather than during one -- and under
**D6** this library does not know which index is which point or when it moved. An `EventProvider`
asked for events when a read arrives would have to own a buffer anyway, so the indirection would buy
nothing and hide where the state lives.

**D18 -- A confirmation is what the outstation retires an event *for*. The buffer bound is the other
way one leaves.** A response carrying events sets `CON`, and the events stay until the matching
`CONFIRM` arrives. `peek` selects, `drop` retires, and the gap between them is the window a master
might fail to answer in.

This is why `EventBuffers.drop` matches on identity rather than equality, and why it is load-bearing
that the events are still buffered while the confirm is outstanding.

A master that never confirms gets the same events again on its next read, until the buffer fills.
`_ClassBuffer.add` evicts the oldest at capacity and raises the overflow flag, so continued
recording can remove an unconfirmed event before the master ever sees it a second time. That is not
a hole in this decision, it is the decision the buffer already made: unbounded retention for a
master that has gone quiet is how an outstation runs out of memory, and the overflow bit exists to
say that data was lost rather than to pretend it was not.

The two interact where a pending selection is evicted. `drop` skips events it cannot find, so a
confirmation retires whatever survived and silently ignores what did not, which is the right outcome
-- there is nothing to retire and nothing to report beyond the overflow bit already set. That case
is covered by tests of its own rather than assumed away: a selection does not always outlive the
wait, and an implementation written as though it does is one eviction from being wrong.

**D19 -- One outstanding response at a time, and a new request replaces it.** Under **D7** there is
one association, so there is one unconfirmed response to track. A read arriving while one is
outstanding supersedes it: the master has evidently moved on, and a confirmation arriving afterwards
would name a response that is no longer the current one.

A refusal counts. An unsupported function or a control sent to a monitor-role outstation is a
response like any other, and leaving the selection standing across one would let a confirmation for
the response *before* it still retire those events. The first draft of this decision was written as
though only the requests that do work superseded, and the implementation followed it -- which put
two refusal branches on the wrong side of the line.

One thing is outside it, and stays outside it: a fragment that did not parse. That is not evidence
the master moved on; it is evidence something arrived damaged, which is exactly when a
retransmission of the held response is the likely next thing to arrive. Discarding the cache on
noise would throw it away at the one moment it is most wanted.

The functions that ask for no response were outside it too, on the grounds that they send nothing
for a later confirmation to be late against. That held while one response was held at a time and
stopped holding as soon as a response could span fragments: one arriving mid-conversation left the
remainder of an abandoned read to be drawn out by the next confirmation, retiring events the master
had stopped waiting for. They end a response like any other request now.

**D20 -- Class 0 is static and classes 1 to 3 are events, answered in one response.** The integrity
poll a real master sends names all four. Static objects come from the `ReadProvider` as they do
today; event objects come from the buffers; both travel in one response, events first.

Events first because a master applies them in order: a static value written after the events that
led to it leaves the point at its current value, which is what the master should end up holding.

**D21 -- A session built without unsolicited responses refuses `ENABLE_UNSOLICITED` and
`DISABLE_UNSOLICITED` alike.** Each is answered with a null response carrying `IIN2.0`. An
outstation that does not support unsolicited responses is not obliged to implement either function
(IEEE 1815-2012 4.4.13), and a function code an outstation does not support is reported with
`IIN2.0` (4.5.9). The certification procedure has a device whose unsolicited mode is configured off
behave exactly as one without the feature, and expects that answer to each of the two requests
(IED Certification Procedure 3.1 rev 1, 8.11.1 and the steps of 8.11.2 for the mode configured
off). The Device Profile such a session writes lists neither function, and its answers agree
with it.

The disable request was agreed to until this was changed, on the argument that an outstation which
sends none is already in the state the request asks for, and to spare a master's startup one
warning. That was a departure from the procedure, and an independent conformance harness reported it
as one. A master is to send the disable request at startup only to an outstation it is configured to
use unsolicited reporting with (5.1.1.2), so the warning marks a master and an outstation that are
configured differently, which is worth an operator's attention.

This is the answer of a session built without unsolicited responses, which is the default. One
built with them takes both requests by class instead (D69).

**D22 -- The class-event indication bits are derived from the buffers, not tracked separately.**
`IIN1.1`, `1.2` and `1.3` say which classes have events waiting. A master polling on indications
never asks for events it is not told about, so a bit that drifts from the buffer is an outstation
whose data is invisible. Deriving them on each response makes drift impossible rather than unlikely.

**D23 -- Overflow is reported until a master has seen it.** `IIN2.3` is set while
`EventBuffers.overflowed()` is true, and `clear_overflow` runs once the response carrying the bit is
confirmed -- not when it is sent. An overflow reported in a response the master never received is an
overflow the master never learned about.

Confirmed, and nothing lost since. A confirmation acknowledges the loss *that response* reported, so
what is compared is the count of events the buffer has dropped -- not a flag, which reads the same
after one eviction and after a hundred. If more were evicted while the confirmation was in flight,
the flag stands and the next response reports it again, because that later loss is one the master
has not been told about.

A *read* response reporting one therefore sets `CON` whether or not any event travels with it. The
bit is the thing being acknowledged, so such a response has something to confirm on its own account.
Without that, a ceiling under which no event fits -- which **D27** explicitly allows -- is a
configuration where no read ever asks for a confirmation, and the flag latches: the master is told
for ever about a loss it was told about once. The same holds for a master that polls only class 0.

Every other response carries the bit without asking. A refusal, a write, a control echo and
`DISABLE_UNSOLICITED` all report the overflow, because the indications are derived on every response
and a master should learn of a loss as soon as it speaks to the outstation -- but none of them is a
place an acknowledgement belongs, and none needs to be. *Any* read retires the report, class 0
included, as the paragraph above says: the line is between a master that reads and one that does
not, not between one that reads events and one that reads static data. A master that never reads at
all has nothing to retire, and nothing it would do with the answer.

**D24 -- `ASSIGN_CLASS` is accepted from Subset Level 3.** TB2016-003b Table 12-49 and the
group tables require it of Levels 3 and 4, so an outstation held to either answers it
(**D110**, **D111**). The earlier decision refused it because the library held no point map
for a master to reassign. `DerOutstation` now loads a map the caller supplies, and the map gives
each point its starting class, so the assignment has a place to live. **D6** still holds: the
library embeds no map. A session built without a class provider, and so a Level 2 or default
outstation, keeps refusing function code 22 with `IIN2.0`.

**D25 -- A repeated request is replayed, not rebuilt, and a repeat is one that matches octet for
octet.** A master that did not receive a response repeats the request. The outstation holds the
request beside the response it produced and the events it selected, and when the same octets arrive
again it sends that response back unchanged.

The comparison is against the request and not against the sequence number alone. A master that
reuses a sequence for a *different* question has retransmitted nothing, and answering it from the
cache would reply to the question before it -- then have those events retired by the confirmation
that followed, acknowledged against a response the master never asked for.

The two shapes differ only when an event arrives in between, and that is the case that decides it.
The confirmation which follows retires the events the response was built from, so a rebuilt response
carrying an event the first did not would have that event retired under a sequence it was never sent
under -- reported once, acknowledged once, and gone, except that the master's copy of the exchange
and the outstation's disagree about which events the sequence covered. Replaying keeps the two in
step at the cost of the newer event waiting for the next read, which is the delay a retransmission
implies anyway.

The cache this needs is not extra machinery. Confirmation has to record which events went out under
which sequence regardless, and the fragment is one more field beside them.

This was decided without the text of the standard, which was not available. **IEEE 1815** may
specify the behavior outright, and if it turns out to say rebuild, switching is deleting the
`fragment` field and re-dispatching the request -- the sequence and the event selection stay either
way. The decision is recorded as a soft one for that reason.

**D26 -- A confirmation carrying `UNS` is ignored.** The bit distinguishes a confirmation for an
unsolicited response from one for a solicited response, and the two count sequence numbers
separately. This outstation sends no unsolicited responses, so a confirmation carrying the bit names
an exchange that never happened, and retiring the solicited selection on the strength of a number
from a different counter would delete events the master has not acknowledged.

Ignored rather than consumed: the master's real confirmation may still be coming, and swallowing the
selection here would lose the events instead of merely mistiming them. This is the same stance as
**D21** -- an outstation that does not send unsolicited responses answers questions about them by
declining to act, not by pretending the exchange exists.

A session built with unsolicited responses on sends such a confirmation to its unsolicited exchange,
and still never to the solicited selection (D70).

**D27 -- Every fragment is fitted to what the master can receive.** ``max_response`` is its own
number rather than the reassembly ceiling ``max_fragment``: one is the largest request this
outstation will piece back together, the other the largest fragment the master on the far end can
accept, and a master advertises its own. Sending past it is not a long response but a discarded one
-- the events were readable and then none of them arrived.

Each fragment is filled with events up to that ceiling. Static data follows them rather than being
paid for first (**D33**), so a read that asks for both is not answered with fewer events than the
same read without a body.

This decision was written when a response was one fragment, and said so. **D28** made it a
conversation; what survives here is the ceiling, applied to each fragment of one.

A provider body that overruns the ceiling on its own is the one case the events cannot be fitted
around, and the read is refused with `PARAM_ERROR` rather than sent. Sending it past the ceiling
loses the whole response -- the master discards the fragment -- and says nothing about why; four
octets that arrive and name the problem let a master narrow its request. Nothing is recorded as
outstanding on that path, so the events stay buffered for the read that fits.

What does not fit is left in the buffer and left out of the selection, so the confirmation retires
only what was actually sent and the class indication bits go on asking for the rest. A master that
reads again gets it.

The fit is found by bisecting the encoder rather than by arithmetic on the header layout, because a
block's size is not a fixed cost per event -- the qualifier widens when the count passes an octet or
an index does. Bisection is sound because the size never falls as events are added.

The ceiling bounds the work and not only the octets. `capacity` has no upper bound, so anything
proportional to the buffer is proportional to a number the operator chose, paid on every read a peer
sends. The selection is therefore cut to what could possibly fit *before* anything is encoded -- the
remaining budget divided by the narrowest an event encodes, which is a strict upper bound rather
than an estimate -- and the buffer is asked for no more than that plus what the deduplication is
about to remove. A four-octet response over fifty thousand events used to cost fifty thousand
encodings; it now costs none.

That is what `peek`'s `limit` is for, and it settles the open question about it. The limit is not
how a count qualifier is answered -- a limit taken before deduplication would come back short -- it
is how a caller avoids paying for a buffer it has no room for. It has to slice while walking the
deque rather than after materializing it, or the call still costs the buffer.

This was a cap rather than a split until **D28** made a response a conversation. What survives of it
is the ceiling itself: every fragment is still fitted to what the master can receive, and a response
that runs out of fragments before it runs out of events still ends with the class indication bits
asking for the rest (**D32**). What has gone is the assumption that one fragment is all there is.

The ceiling is not only the read path's. A control response is the request echoed with a status per
object, and one that will not fit is refused *before anything is dispatched* -- a control that
executes and cannot report its outcome is worse than one that never ran, because a master that
learns nothing about an operate is a master that may send it again. The echo is measured with a
probe status, since an object's encoding is a fixed size for its type and the status sits inside it.

A ceiling below a response header is refused at construction. Every answer such an outstation could
give would break it, including the refusal it would give instead, so the number is rejected where it
is set rather than logged on each response that overruns it.

**D28 -- A confirmation that continues a response is answered with the next fragment.** `CONFIRM`
answers with nothing when nothing is outstanding or the outstanding response was the last one; when
the outstanding response has more behind it, the answer is the next fragment.

This is the one place the session answers something that is not a request, and it is worth being
explicit that it is not an exception being carved out: under **D18** a confirmation is already the
event that moves the state machine on. It retires what was sent. Sending what comes next is the same
transition.

**D29 -- Each fragment is built from the buffer as it then stands.** Not built ahead and queued, and
-- the part a first draft of this got wrong -- not carried as a remainder either.

The obvious design is for `_Outstanding` to hold the events that did not fit and for the next
fragment to come off that list. It cannot. `_Outstanding.events` holds strong references on purpose,
so that `drop` still matches what it is given after an eviction; a remainder held the same way keeps
the whole buffer alive for as long as a master is slow, which is exactly the unbounded retention
**D18** and **D27** exist to prevent. Worse, it would let an event that has since been *evicted* go
out in a later fragment, so a master would receive an event the outstation had already reported
losing.

So a continuation peeks the buffer again and takes what fits, exactly as the first fragment did.
`_Outstanding` keeps only what it sent, plus the fact that more remains. Events evicted in between
are simply gone, which is what the overflow bit is for; events recorded in between join the
response, which costs nothing and saves a round trip.

That last is true only while the response is still sending events. Once any static data has gone out
the conversation is in its static half and takes no more (**D33**), because an event placed after
static already sent would leave the master holding a reading older than the event that superseded
it. Those events wait for the next response, and the class bits go on asking for them.

That last point is why this needs a bound rather than a rule about which events belong to which
response. A buffer filling as fast as it drains would otherwise answer for ever. See **D32**.

The rule this states is not "hold nothing". A response does hold the provider's body across its
fragments (**D33**), and the difference is worth naming, because "carry nothing" and "carry one
body" are two rules, and asserting both without a reason reads as a contradiction.

What may not be held is state that **grows while it is held**, or whose staleness would put
something on the wire that is no longer true. The event remainder fails both: the buffer behind it
keeps filling as the device polls, so holding a remainder means holding against a moving target, and
an evicted event sent from it would be one the outstation has already reported losing.

The provider's answer fails neither. It is caller-sized too -- **D35** lets a provider return as many
blocks as its point map needs, and all of them are held until they are sent -- but it is a *snapshot*
taken once and consumed block by block, so it shrinks with every fragment and cannot grow. And a body
a few round trips old is a stale *reading*, which is a different thing from a false statement about
what was lost.

The distinction is therefore not size. It is that one of them is finished being produced and the
other is not.

**D30 -- A request arriving mid-sequence ends the conversation.** Under **D19** a new request
supersedes what was outstanding, and a partly-sent response is no different: the master has moved
on, and the events it did not take stay buffered for the read it just sent. The fragments already
confirmed stay retired, because they were received.

Under **D29** what is discarded is the fact that more was coming and the provider's body held for
the last fragment -- no remainder, because none is held. That makes this decision cheap to implement
and easy to get wrong in the other direction: forgetting to clear the flag would have the next
confirmation continue a response the master has already abandoned, and forgetting the body would
leave a read's answer to be delivered inside somebody else's.

**D31 -- Opaque static data is not split, and a body that does not fit is refused.**
`ReadProvider.read` returns octets, and this library cannot tell where one object inside them ends,
so there is no honest place to cut one.

That is the fallback rather than the rule -- see **D35**, which gives a provider a way to say where
its objects end. A provider that does not is answered as it always was: fragmentation lets a large
buffer of *events* reach a master, and a static read too large for one fragment is refused.

**D32 -- A response is bounded in fragments, not only in octets.** One conversation carries at most
so many, and the last of them sets `FIN` whether or not the buffer is empty -- after which the class
indication bits go on asking, which is **D27**'s cap reached later and with most of the buffer
delivered.

Reaching the bound ends the events, not the response. A read that also named class 0 still owes the
master its static data, so the provider's body goes out with `FIN` as it would have anyway
(**D33**). Stopping short of it would answer a request for static data with events and nothing else,
which is a worse failure than being chatty.

Which means the bound is on the fragments of events, and a response may carry further ones for the
static data: one for a provider answering in octets, and as many as its blocks need for one
answering in blocks (D35). Counting those against the bound would have an outstation that reached it
drop the static data instead -- the failure the paragraph above rules out, reintroduced by the
arithmetic.

A bound is needed because **D29** lets events recorded mid-conversation join it. Without one, an
outstation whose device polls faster than its master confirms never sends `FIN`, and a master that
is waiting for the end of a response is a master that never issues another request.

The bound counts the fragments that carry **events**. Static continuations are outside it, and the
difference is what the bound is for: a device can keep recording events during a conversation, so
without a bound the events never end. The provider's blocks are a finite list read once when the
response began (D33 and D35), and every static fragment consumes at least one of them, so that half
terminates by construction. Bounding it as well would mean refusing to finish answering a request
whose data the caller had already handed over.

The bound is **sixteen fragments**, and it is a count rather than an octet budget or a deadline. A
count is the one of the three that can be reasoned about from a log line, and sixteen is not
arbitrary: it is one full trip through the application sequence space, so the *events* of a response
use every sequence number at most once.

That is a statement about the event half and not about the conversation. Static continuations are
outside the bound, so a response whose provider answers in blocks can pass sixteen fragments and go
round the sequence space again -- twenty-eight fragments, with sequences 0 to 15 and then 0 to 11,
is a legitimate answer. The argument for sixteen is unaffected, because it was always an argument
about bounding events; what it does not do is characterize the whole exchange. **D34** is where that
matters. A full default buffer of a
thousand events is about seven fragments at the 2,048-octet ceiling, so sixteen leaves room for a
buffer twice that size while still stopping one that fills as fast as it drains.

An octet budget was the alternative worth weighing -- it costs the same for many small fragments as
for few large ones -- and was not taken because there is no number for it that explains itself. A
deadline was not taken because the session is clock-free apart from the select timeout, and a
response whose length depends on how fast the machine is is a response that cannot be pinned in a
test.

**D33 -- Static data travels in the last fragment.** A read naming class 0 and an event class is
answered with the provider's body after every event, not alongside the first of them.

This falls out of **D20** and is easy to get wrong: putting static data in the first fragment --
which is what the current single-fragment code does, and what a naive split would keep doing -- has
the master apply it *before* the events in the fragments that follow, so it ends up holding an event
value older than the reading the same response carried. The whole point of events-before-static is
that the static value wins.

The body is read once, when the first fragment is built, and held until the last -- the one thing a
response carries across its own fragments, which **D29** explains the shape of.

Three reasons, in increasing order of how much they matter. A response reporting two different
values for one point over its own length is a worse answer than one a moment old. The provider is
the caller's code and may poll a device to answer, so calling it once per fragment turns one logical
read into several.

And the one that decides it: a body re-read at the end might no longer fit. The response would then
be mid-conversation, already committed, with nothing good to send -- **D31**'s refusal is an answer
to a request, not to a continuation of one this outstation has already begun. Measuring the body
once, at the start, is what makes the last fragment's fit knowable from the first.

**D34 -- A confirmation naming the previous fragment re-sends the current one.** Not ignored, which
is what the rest of these decisions would otherwise have it do, and which deadlocks the
conversation.

Walk it through. The outstation sends fragment *n*, the master confirms it, the outstation retires
those events and sends *n+1*. If *n+1* is lost, the master repeats its confirmation of *n* -- and
`_confirm` matches on the *outstanding* sequence, which is now *n+1*. The repeat matches nothing, is
logged and dropped, and the outstation sends nothing. The master waits for a fragment that will
never come and the outstation waits for a confirmation that will never arrive. Neither side is wrong
and the exchange is over.

So the outstation remembers one sequence number beyond the current one: the fragment just confirmed.
A confirmation naming it replays the fragment already built and outstanding, byte for byte, and
retires nothing -- the events it named were retired when it was first confirmed. A confirmation
naming anything else still retires nothing, as **D18** has it.

This is **D25** one layer up: the same choice between replaying what was sent and rebuilding it,
answered the same way and for the same reason. Rebuilding would send a different set of events under
a sequence the master is about to confirm.

One sequence of history is enough because there is only ever one fragment outstanding, and it is
replayed as often as the master asks for it -- a continuation lost three times is sent three times.
What is not answered is a confirmation *two sequence positions old*, which names a fragment this
outstation has already seen confirmed and moved past. A master in that position has lost the
conversation rather than a fragment of it, and **D30** lets its next request start a new one.

One position of history is unambiguous locally and not globally, which **D32** makes reachable. A
conversation that passes sixteen fragments goes round the sequence space again, and a confirmation
delayed by exactly sixteen then arrives naming the number `previous` now holds -- so it is answered
with a replay rather than ignored.

That is deliberate rather than overlooked, and it is harmless: a replay retires nothing and sends
the fragment the master is owed next, so the worst case is a duplicate of something it was waiting
for. Distinguishing it would mean tracking sequences the association has actually spent, which is
machinery for a link that has already mislaid sixteen fragments' worth of ordering -- and a master
that far behind has lost the conversation, which **D30** already answers.

**D35 -- A provider may say where its objects end, and static data then splits too.** `ReadProvider`
keeps `read`, which returns octets and is the contract. Beside it, a provider may implement
`read_blocks`, returning the object blocks it would have concatenated. A provider that does gets its
static data split across fragments at a block boundary; a provider that does not is answered under
**D31**.

Optional rather than replacing `read`, and that is the whole of the decision. Replacing it would be
a breaking change before 1.0 for every caller, including the ones whose point maps fit a fragment
and who would gain nothing. It would also have this library holding a list of the caller's objects
rather than a body it forwards, which is closer to knowing the point map than **D6** wants to be.

The limit it lifts is not hypothetical. A class 0 poll over roughly 290 analog points already
exceeds the 2,048 octets a master typically advertises, which is a mid-sized site rather than a
large one. **D31** alone would refuse those reads, and an outstation that cannot answer an integrity
poll is not much of an outstation.

A block is still not split. The unit is the object block the provider hands over, so a single block
larger than a fragment is refused as **D31** refuses a body -- this moves the boundary from the
whole body to one block of it, and does not remove it.

**D36 to D43** are the DER profile's: what ships (the machinery, and of the data only what
its publisher permits), indices resolved once at load, points bound by callables, integer
variations as the baseline, support derived from binding, unbound optional points absent.
They are argued in [`planning/DER_PROFILE.md`](planning/DER_PROFILE.md), which also records
which of them are built.

**D44 -- A master's time write goes to the caller, and the session only keeps the
indication.** `Session` takes a `time_sink` and a `need_time` flag. A write of group 50
variation 1 hands the sink the time in milliseconds, UTC, and clears `IIN1.4`; without a
sink the write is refused as an unknown object, as every other write still is. What the time
means is not the session's to decide: an outstation whose clock is disciplined elsewhere may
record the write and apply nothing, and one with no clock of its own may keep an offset. The
indication is the protocol's and so it lives here; the clock is the device's and does not.
`DELAY_MEASURE` is answered with the time the request was held, which over TCP is close to
nothing and is reported honestly anyway, because the master's arithmetic depends on it.
*Trade-off:* the session cannot say whether the time was applied, against a library that
never sets a clock it does not own.

**D45 -- Freezing is the caller's, through a `FreezeProvider`, and absent one the freeze
functions stay refused.** Under **D6** this library does not know which counters exist, so a
freeze is passed on as the object headers the master named and whether it asked for a clear.
An outstation given no provider has no counters, and accepting a freeze of nothing would
tell a master a log entry exists. The two no-response freezes execute and say nothing, the
same carve-out **D9** makes for `DIRECT_OPERATE_NR`; without a provider they are dropped as
before. A frozen counter event is always recorded, never compared with the previous freeze:
it is an entry in a log, and two freezes of a counter that did not move are two entries.
The freeze-at-time functions remain refused. *Trade-off:* whether a clear is honored is the
provider's decision and invisible at this layer, against a session that would otherwise have
to own the counters.

**D46 -- An event group read by name is answered from the buffers.** A master may read
binary input events, analog input events or frozen counter events by their own group rather
than by class, and the IEEE 1815.2 implementation table requires an outstation to parse
that. Such a header selects events of its kind across every class, class 1 first, and is
confirmed and retired exactly as a class read is. It is answered in variation 0 or in the
variation this session reports; another variation is left to the provider, so the master
hears that the object is unknown rather than receiving a variation it did not name. Counter
change events are never buffered, and reading that group is answered with nothing. Without
buffers nothing changes: the header reaches the provider as it always did.
*Trade-off:* a read crossing classes has no order to offer but the classes' own;
**D52** later gave events an order of their own and uses it.
From Level 3, counter change events are buffered and read by group as well (**D124**).

**D47 -- The analog event variation and reporting mode are the caller's to choose.** The
default stays timed, and stays every change, for the reasons **D17** gives. IEEE 1815.2
selects otherwise for analog inputs: the 32-bit variation without time, which a Level 2
master is certain to parse, and only the most recent event per point. So `Session` takes
`analog_event_variation` and `EventBuffers` takes `analog_latest_only`, and the bound on
how many events could fit a fragment follows the variation rather than assuming the timed
size. Binary and frozen counter events are never collapsed, because for those the sequence
is the information. *Trade-off:* two ways to report an analog change, against a profile
whose masters are promised one of them.

**D48 -- The Device Profile is generated from the objects it describes, and says nothing it
cannot read from them.** The point lists come from what the outstation serves, the limits
from `Session.facts`, and the implementation table from the same facts the session
dispatches on; the tests send the session every request the table lists and a sample of
what it omits. Figures that need a measurement (clock drift, response time, timestamp
error) and a conformance test result are left out, which the schema permits: an absent
element says "not stated", where a plausible default would be a claim nobody checked.
The schema and stylesheet are the DNP Users Group's and are named by the document, not
shipped with it. *Trade-off:* a sparser document than a hand-written one, against one
that cannot drift from the device.

**D49 -- A request that acts is acted on once, and its retry is answered again.** A master
that does not hear the answer to an operate, a direct operate or a freeze sends the same
request again, with the same sequence number, and cannot tell whether the first one arrived.
The session keeps the last such request and its answer; one that repeats it octet for octet
is answered from that record and nothing is done a second time. A pulse that fires twice
because a response was lost is the failure this prevents. A select is different and keeps its
own rule: a repeated select with the same sequence number is the same selection, and its
timer is not restarted, so a master cannot hold a selection open by retrying it.
*Trade-off:* a master that really does mean the same control twice must advance its
sequence number, which is what the protocol already asks of it.

**D50 -- A broadcast is acted on, never answered, and reported in the next response.**
Nothing is sent in reply to a broadcast at any layer, including a link acknowledgment. A
master is to send a broadcast as user data that asks for no link confirmation. One sent
as confirmed user data is acted on as well and still not acknowledged, since every device
is to accept and process that function and none is to reply to a broadcast whichever
function it carries (IEEE 1815-2012 9.2.4.1.3.6). It counts frames as confirmed data to
the outstation's own address does: it is taken only after a link reset, and the same frame
sent again, as a master that waits for an acknowledgment will send it, is not acted on a
second time. A link reset or a link test sent to a broadcast address is still not acted
on. A link reset sent to the outstation discards a broadcast left half received, as it
does any other fragment, so segments from either side of the reset are never joined. A
freeze and a time write are always carried out. A direct operate is carried out only when
the session was built with `broadcast_controls=True`, because a control that reaches every
outstation on a network at once is the caller's decision and not a default. The indication
`IIN1.0` is set in the next response to the master. Under the two addresses that ask for it
to be confirmed, that response requests a confirmation and the indication stands until one
arrives; under the address that does not, it is cleared once it has been reported.
`OutstationServer(broadcast_datagrams=True)` listens for datagrams on the listening port
and takes only broadcasts from them, since a stream reaches one outstation and a master
addressing several uses a datagram. It is off by default and refused with TLS: a datagram
carries no certificate, and would go around the allow-list **D8** requires.
*Trade-off:* a plaintext listener that enables it accepts a freeze or a time write from
anyone who can reach the port, which is why it is not the default.

**D51 -- A confirmation has a deadline, and a late one does nothing.** `confirm_timeout`,
ten seconds unless set, is how long a response waits for its confirmation. One arriving
after that retires no events and continues no multi-fragment response: the events stay
buffered for the next read. A master that timed out and moved on has, by then, no record of
what the confirmation would have acknowledged, and an outstation that honored it would drop
events the master never kept. `None` restores the old behavior of waiting indefinitely.
*Trade-off:* events are sent twice to a master that confirms slowly, against events lost to
one that gave up.

**D52 -- Events are chosen by the headers of the read and sent in the order they happened.**
Every event carries the order in which it was recorded. A read naming several classes, or
several event groups, selects what each header asks for and then sends the selection oldest
first, so a master replaying the response sees a point close before it opens if that is what
happened. This replaces the order **D46** settled for, in which a read crossing classes
took them highest class first. A header with a count takes the oldest events of its kind,
whichever class holds them.
*Trade-off:* an object header per run of same-type events rather than one per type, which
costs a few octets in a response that mixes them.

**D53 -- The indications say what is wrong with a request as precisely as the standard
allows.** Three cases were answered more coarsely than they could be:

- A control function sent to an outstation with no control provider is answered with
  `IIN2.1`, object unknown. Every outstation knows the function; what a monitor lacks is
  an output for it to act on. This narrows **D9**, which stays true of functions this
  library does not implement.
- A read whose range names no point, or runs past the last one, is answered with `IIN2.2`,
  parameter error, and a read of a type the outstation has none of with `IIN2.1`. A provider
  says which by raising `ParameterError` or `UnknownObject`.
- A control naming a point that is not installed is echoed with status 4 and `IIN2.2` is
  set as well. One arriving with a status other than zero is a format error and is not
  passed to the provider. The echo is still per object, as **D14** has it; a master that
  reads the indications before the objects reports the whole request as rejected, which
  one of the interoperability peers does, and the request was one point to begin with.

A class indication (`IIN1.1` to `IIN1.3`) is no longer set for events the response itself
carries, since a master reading it would poll again for events it is already holding.

**D54 -- The data link's secondary station keeps the frame count.** The outstation never
asks for link confirmation, but a master may, and the secondary side of that exchange has
state: confirmed user data is accepted only after the master has reset the link, the frame
count bit alternates from there, and a frame repeating the last count is acknowledged
without being handed up a second time. A frame whose count-valid bit disagrees with its
function is not answered. Before this the link layer acknowledged anything well formed,
which a master retrying over a poor link could turn into a duplicated request.
*Trade-off:* state per association in a layer that had none.

**D55 -- A DER outstation can be held to Subset Level 2 exactly.** `DerOutstation(level=2)`
answers a variation 0 read with the variations a Level 2 master is required to parse,
reports no frozen counter events, clears counters on a freeze-and-clear, and substitutes
the flagged variation for an unflagged one whenever a point's quality is not normal, so a
master never reads a healthy-looking number from a point that is offline. IEEE 1815.2 asks
for more than Level 2 offers in places (32-bit setpoints, counters that are never cleared;
any level given clears on a freeze-and-clear, D107), so this is a mode for testing against
the subset and for masters that implement only that, and not the default (D106, D107). A cold restart is supported when the session is given a
`restart_handler`; without one the function is refused, because a library cannot restart a
process it does not own. The property of the same name sets or removes the handler later,
which turns the function on or off from the next request with no restart: a device whose
configuration turns cold restart off does not have to drop its master to apply it.

**D56 -- Curves live in a store with the standard's three rules, and a function gets its
curve by asking.** `py1815.profile.curves.CurveStore` is the state behind the multiplexed
curve block of clause 6.1.3: the curves, which one the edit window shows, and which
function names which. It binds the block's points itself and enforces what the clause asks:
a selector naming a curve that does not exist is refused with `OUT_OF_RANGE`; a curve named
by an enabled function is locked, and a write to its type, units or points is refused with
`AUTOMATION_INHIBIT` and changes nothing; and the indicator that the selected curve is
referenced follows the functions' curve numbers. Both statuses are the ones the clause
recommends. A function's curve number is bound through `reference`, which states the curve
types the function follows and returns a callable giving its `Curve`. Pointing a function
at a curve of another type, or changing the type of a curve under a function that names it,
is refused with `NOT_SUPPORTED`; the standard names no status for that case. The values of
a curve are kept as they travel, because their scaling depends on the units the curve
declares, and the function applies it. This is what **D41** planned as a builder-owned edit
buffer, built as a store a caller binds so that a device with its own curve storage can
bind the block to that instead.
*Trade-off:* a caller wires the store to its functions itself, against a builder that would
have to know every function's curve types.

**D57 -- The inputs of a disabled function are sent without the ONLINE flag.** Clause
6.1.1 requires it: the value is still reported, marked as not in effect. A function is the
points the tables give one purpose under one heading, around an enable output paired with
a supports input, so the outstation derives the rule from the tables and a caller binds
nothing extra. Two inputs are exempt because what they say holds either way: the supports
input, and the input reporting whether the function is enabled. A quality worse than good
is never replaced, so a source that cannot be reached still says so. Whether a function is
enabled is what its enable output stands at, asked as the output's status is asked (D65).
Enabling a function therefore produces events for its inputs, which is how a master
following events learns the settings came into effect.
`DerOutstation(disabled_offline=False)` turns the rule off,
for a controlling station that discards any value not flagged ONLINE and so could not
verify a setting before enabling the function it belongs to.
*Trade-off:* conformance by default, against masters that read the flag as "bad data".

**D58 -- Reassembly follows the updated reception table.** The DNP Users Group replaced the
transport function's reception state table after the standard was published (TB2013-003).
Two of its rows were not what this library did. A segment that repeats the one before it,
octet for octet, is a link-layer repeat: it is dropped and the series continues, where it
used to abandon the series. And a series that ends having carried no application data
hands nothing to the application layer, where it used to hand up an empty fragment. A
segment that repeats the previous sequence number with different contents still abandons
the series, as does everything else that broke it before.

**D59 -- What is not a request is not answered.** A request is one whole fragment: it
holds an application header, it is both first and final, and it does not carry the
unsolicited bit unless it is a confirmation. A fragment failing any of those is discarded
without a response, and still ends an armed select. Before this a fragment too short to
hold a header was answered with a parameter error on a sequence number read from an octet
that might not be one, and a fragment marked as the middle of a longer message was
processed as though it were whole. The same reasoning is applied one layer down: a link
frame whose length contradicts its function (user data with none, or a reset with data
behind it) is dropped. Inside a well-formed request the rule is still **D9**: a read or a
write that names no object is refused out loud, with the parameter error indication.
An outstation or master address in the range the protocol reserves, or the same address
for both, is refused when the session is built.
*Trade-off:* a master sending something badly broken gets silence and a timeout, against
an outstation that answers noise.

**D60 -- An event stamped before the clock was set is sent with relative time.** A binary
event with absolute time is a statement that the clock was right (TB2017-003). A session
that asks its master for the time has a clock nobody has set, so binary events recorded
until the time is written are marked, and are sent as offsets from a common time of
occurrence whose variation says the clock was not synchronized. Once the time is written,
events are stamped by a set clock and travel with absolute time as before. Asking for the
time again later does not unset the clock; a restart does. A master may also read the
relative-time variation by name, which the Level 2 subset requires an outstation to
answer, and then every event is sent that way behind a common time saying which kind of
clock stamped it. A relative time is sixteen bits, so a run of events gets a new common
time whenever one falls outside that reach, the clock's state changes, or a new fragment
begins. `EventBuffers.synchronized` is the state, and a caller recording its own events
can say so per event. Only a session that asks for the time clears it; one that does not
leaves it as the caller set it, since a clock can be unset for reasons of its own, such as
a network time source that has not yet answered.
*Trade-off:* a master that cannot parse the common time object cannot read events from an
outstation whose time it has not yet written; a Level 2 master is required to.

**D61 -- Time is set by either procedure, and only an outstation that can take it asks.**
Beside the write of the absolute time (**D44**), the session answers the procedure meant
for networks: a request to record the current time, then a write of when that request was
sent, to which the outstation adds the time that has passed since it arrived. The request
may be a broadcast. A write of the recorded time with no request before it is a parameter
error, and a recorded time is used once. `need_time=True` without a `time_sink` is refused
when the session is built: an outstation that asks for the time and cannot take it would
ask in every response for as long as it ran.

**D62 -- A function code can be turned off by configuration.** `Session` takes
`disabled_functions`. Each is then refused exactly as a function this library never
implemented: with the unsupported indication, or with silence where the function takes no
response or arrives as a broadcast, and in neither case acted on. The device profile
leaves out what is disabled. An outstation with no use for cold restart, or whose clock is
set some other way, is safer not accepting the function than accepting and ignoring it.
Confirm cannot be disabled.

**D63 -- A static group may be read by index, and every index named has to exist.** The
subset tables list a read with an index-prefixed qualifier as a request a master may send
and require it of an outstation at no level, so refusing it was conformant. It is answered
all the same: the profile's points sit in blocks with gaps between them, and a master that
wants three points from three blocks otherwise sends three ranges or reads everything
between. The answer is the objects named, in the order named, each behind its index, in
the qualifier the request used and not a narrower one, for the reason **D14** gives for an
echo. A point named twice is sent twice. A block holds one variation, so a point whose
flags force the flagged variation starts a block of its own, exactly as in a range.

An index that is not a served point refuses the whole header with `PARAM_ERROR`, where a
range is allowed to cross a gap and return what exists. The difference is deliberate. A
range is a master saying "whatever is in here", and it cannot know where the gaps are. An
index is a master saying a point is there, so a wrong one is an error in what the master
believes about the device, and answering with the points that do exist would bury it in a
response that looks complete. A read that names no index is the same error. So is one
that names a point with nothing to report, which today means a frozen counter that has
never been frozen: a range passes over it, and a read that named it and got back clean
indications and no object could not tell "never frozen" from "answered". The object is
known in every one of these cases, so the indication is the parameter one and not
`OBJECT_UNKNOWN`.
*Trade-off:* a master probing for which indices exist gets a refusal instead of a partial
answer, and has the range read for that.

**D64 -- A master that is not known in advance is whoever speaks first on a connection.**
`Session(master_address=None)` serves a master it was not configured for, which is the
position of an outstation shipped to a site whose controller nobody has named. The first
address to send a frame to this outstation on a connection is the master, replies go to
that address, and it holds for as long as the connection does. A frame from a second
address on the same connection is dropped, for the reason a configured master's check
already gives: one association has one set of sequence numbers, one pending
confirmation and one select awaiting its operate, and two masters would interleave over
them. A new connection starts again, so a master that restarted under a different address
is served, and what belongs to the association (the restart indication, buffered events)
is there for whoever connects, as it is for a reconnecting master under **D7**. That
answers the choice between refusing a second address and letting it displace the first:
refused within a connection, where two masters can be alive at once, and displacing
across connections, where the first is by definition gone. An address no master can have
(reserved, a broadcast address, or the outstation's own) is not taken as one, and a
broadcast names nobody, so it opens no conversation. The device profile document says
source addresses are never validated and any data link address is expected.
*Trade-off:* the address was never authorization, and without transport security this
makes plain what was already true: any peer that can reach the listener can read, and can
command if controls are bound. A deployment that needs to restrict that uses the
listener's TLS allow-list, or the network.

**D65 -- An output's standing value is one question, and a read-only outstation refuses
controls on a status the caller chooses.** Two things about outputs, decided together
because they meet in a device that has more than one way in.

*What an output stands at.* An output's status and the input that mirrors it are the same
statement, so they are answered the same way: from the binding's `status` reader when it
has one, and from the last write this outstation accepted when it has none. Before this
the status used the reader and the mirroring input used the last write, so a device that
applied something other than what was written (a limit, a ramp, a clamp) reported the
applied value in one group and the request in the other. With one source, the mirror also
raises an event when the value in force changes with no command behind it, which is how a
master learns its setpoint was reduced after it was accepted.

Whether a function is enabled (D57) is a third reading of the same thing, the standing
value of its enable output, and it is answered from the same place. It used to be the last
write accepted here whatever the reader said, which was wrong whenever the device knew
better: a function already enabled when the outstation started had its inputs marked as
not in effect, one the device turned off by itself kept them marked as in effect, and a
read-only outstation, which accepts no write, could never show a function as enabled at
all. A standing value that cannot be vouched for, because the reader failed or nothing has
been written, is not taken as enabled.

*Read-only.* `DerOutstation(read_only=True)` reports and does not command. A control on a
bound output is refused per object, on select, operate and direct operate, before its
value is examined and before the binding's `check` or `apply` is asked anything; a direct
operate that takes no response is dropped unexecuted. The status is `NOT_AUTHORIZED` by
default, because the truth is "not through this interface" and `NOT_SUPPORTED` would say
the point cannot be controlled at all; a caller that knows another master holds the point
may choose `BLOCKED_OTHER_MASTER`. A point with no binding is still `NOT_SUPPORTED`, since
that is a different fact. Reads, freezes and the time write are unaffected: a freeze
changes what the outstation reports and not what the device does.

A read-only outstation still reports what its outputs stand at, from the status reader. It
does not vouch for a write it accepted before it became read-only, since another interface
may have changed the value since, so without a reader it reports the binding's initial
value or that it has nothing to report. The role is an attribute and may change while the
outstation runs. A change in either direction forgets the writes the outstation accepted,
so an output with no status reader reports nothing until it is written under the new role,
instead of reporting a value another interface may since have changed. A select is
permission given under the conditions of the moment, and each direction ends one
differently. Becoming read-only leaves a select armed, so the operate it was granted for is
refused with the read-only status like every other control: `NO_SELECT` would tell the
master to select again when the truth is that this interface may no longer command. Giving
control back withdraws, in every session the outstation wired, a select granted before the
outstation was read-only, so an operate arriving afterwards finds none and has to select
again. The device profile document for a read-only outstation lists no control requests
and still lists output status.
*Trade-off:* a master that commands a read-only outstation gets a refusal per point and
not the unsupported-function indication, so it has to read a status code to learn why. And
an enable output's status reader is called once for each input of its function that is
read, so it has to be as cheap as any other reader.

**D66 -- The event policy is data the caller hands over, and the library reads no file.**
The tables give each point a default event class, and what a controlling station wants
reported differs by deployment, so `DerOutstation` takes an `event_policy`: an
`EventPolicy`, or the plain mapping `EventPolicy.from_mapping` makes one from. It holds a
rule for each kind of point and exceptions for points named one at a time, and a rule may
set the class (1, 2 or 3), turn events off, and for an analog input state a deadband. The
library defines that mapping and validates it. It does not define a file format and does
not open a file: a caller that embeds the outstation already has a configuration format
and a loader for it, and a second format here would be one more thing to keep in step with
the first. JSON and YAML both load to the mapping as it stands.

Three rules decide what a policy means. For the class, a rule naming the point outranks
the rule for its kind, which outranks the tables. A kind's rule moves only the points the
tables already have reporting: a "supports" input, or a point the tables give no class,
stays static under a rule for every binary input, and is given events by naming it. For
the deadband, a rule naming the point outranks the deadband given to `Binding.read`, which
outranks the rule for its kind, so the more specific statement wins and, between two that
name the same point, the deployment's data wins over the code. A policy deadband is in
engineering units and is converted with the point's multiplier, because the person writing
the policy knows volts and not counts; the one given to `Binding.read` stays in transmitted
units, as it was. Turning events off leaves the point in class 0: it stops reporting
changes and is still read. A counter's rule governs the event each freeze logs.

A policy that cannot be right stops the build, with `ValueError` for what is wrong in
itself (a class outside 1 to 3, a negative deadband, a deadband on anything but an analog
input, a rule for an output, a key it does not know) and `MapError` for what is wrong
against the map (a point the map does not hold, events for a point left out of class 0 or
for a counter with no frozen counter, a deadband on a point that reports none). A point the
map holds and the binding does not yet serve is not an error, so a policy may be written
for the whole profile ahead of a binding that grows. The device profile document lists the
class and the deadband in force, read from the outstation and not from the tables.
*Trade-off:* a caller wanting a policy file writes the three lines that load one, against a
library that would otherwise own a format, a parser choice and a dependency for it.

**D67 -- Coverage is a report read from the built outstation, and no part of what it
answers.** `DerOutstation.coverage()` lists every point of the resolved map with where its
value comes from: bound by the caller, mirrored from a bound output, derived as a
"supports" input, fixed by the tables, or absent. These are the builder's own cases and
are recorded as it resolves them, so the report cannot disagree with the wire about which
points exist, and `conformant` is the test `strict` applies. Absent means what **D43**
means by it: nothing serves the point, a class 0 read does not carry it and a read of its
index is refused.

Offline is a different thing and is kept apart. A point that is offline is served, and is
sent with its ONLINE flag clear: its source cannot be reached, it has never been read or
written, its function is disabled (**D57**), or its source called it good and handed over a
value with no number, which goes out as zero with a reference error. That is a fact about a
moment and not about the binding, so the report asks each source once when it is made and
records the quality beside the source, and whether ONLINE went out is read from what the
wire carries and not inferred from the quality. Two reports of one outstation agree on every source and may differ in
quality. A deployment tracking growth compares sources; one asking why a master sees a
point flagged reads the quality.

Nothing that answers a master reads the report, and taking one buffers no event and
changes no output. Its text is for people and is not a format to parse: the dataclasses
are the interface.
*Trade-off:* a report costs one call to every source, and a source that is slow or counts
its reads will notice; a report that did not ask could not say which bound points are
dark, which is the half of the question a growing deployment cannot answer from its own
configuration.

**D69 -- Unsolicited responses are off unless a session is built with them, and a master
enables them by class.** `Session(unsolicited=True)` turns them on. Off is the default,
which is also what the DNP Users Group's guidance on default settings recommends
(AN2015-001), and off means a session answers as a device without the feature does:
`ENABLE_UNSOLICITED` and `DISABLE_UNSOLICITED` are refused as unsupported (D21), and a
confirmation carrying the unsolicited bit is ignored (D26). The
certification procedures put it the same way: a device with the mode off behaves like
one without the feature. When this was built, a corpus of some forty thousand framed
exchanges was run through sessions before and after the change and returned the same
octets; the existing tests of the session's answers, none of them changed, are what
hold it from here.

On, a request to enable or disable names classes 1 to 3 with the class object (group
60, variations 2 to 4) and the qualifier for all of it (0x06), and is answered with a
null response. Anything else is refused out loud and changes nothing: class 0 or
another object is an object the function does not apply to (`OBJECT_UNKNOWN`), and a
class named with a count or a range, or a request naming nothing, is a parameter error.
A request is applied whole or not at all, because a master told its request failed has
no way to learn that half of it took effect. Enabling by point, which the standard makes
optional, is not offered. Every class starts disabled after a restart, as the standard
requires, and what a master enabled survives a new connection, because it belongs to the
association (D7). An event recorded before its class was enabled is reported once it
is, unless a poll has read and confirmed it first. A broadcast enable or disable is not
acted on, which is the default the same guidance recommends.

The session still does no I/O. It gains a second entry point for traffic nobody asked
for: `initiate()` returns the octets that are due, usually none, and `initiate_after()`
says how many seconds until the clock alone could change that. Time is the injected
clock. `OutstationServer` calls them, so a caller writes no loop. Where an unsolicited
response goes is answered in one place, `_unsolicited_destination`, which names the
master being served and says nowhere, so nothing is sent, when there is none (D72).
*Trade-off:* a master that wants unsolicited reporting from an outstation it did not
configure gets `FUNC_NOT_SUPPORTED` until someone turns it on, against an outstation
that never sends anything its operator did not choose to send.

**D70 -- An unsolicited response is one fragment in a sequence series of its own, and is
rebuilt for each retry.** A session that reports unsolicited announces itself after a
restart with a null response: no objects, function 130, first and final, asking to be
confirmed, carrying the restart indication while that stands. It is sent again at every
timeout, without limit, until it is confirmed, and no events are sent unsolicited before
then. It is sent again after a restart, and to a new connection if it was never
confirmed: an outstation that waits for its master to connect sends what it has when
that connection comes (TB2016-004).

After that, events in an enabled class are sent in a response built by the code that
answers a class poll: the same selection, order, encoding and fit to the fragment
(D27, D52). It is one fragment, first and final, as the standard requires; what does not
fit follows once it is confirmed. Its events stay buffered until a confirmation carrying
the unsolicited bit and its sequence number arrives (D18). Unsolicited sequence numbers
are a series of their own, starting at zero. Only the response most recently sent can be
confirmed, and that confirmation has no deadline of its own: a master confirms an
unsolicited response on receipt, so one naming the response last sent means it arrived.

A response not confirmed within `unsolicited_confirm_timeout` (five seconds unless set)
is built again from the buffers as they then stand, for the reason D29 gives: they keep
moving, and a copy held from the first transmission would resend an event the outstation
has since reported losing. If what is built matches what was sent, octet for octet, it
goes out under the same sequence number and is an identical retry. If anything differs,
an event recorded since or an indication that changed, it takes the next number and is a
regenerated retry. The standard allows either and requires exactly that of each, since
a master tells a repeat from a new response by those two things together.

`unsolicited_retries` bounds how many times a response carrying events is sent again.
No limit is the default, as AN2015-001 recommends, since delivering what it reports is
the outstation's job. When a limit is reached the series ends, the events stay buffered
and a class poll reads them, and reporting waits for a reason to start again: a newly
recorded event, any request from the master, a new connection, or `unsolicited_resume`
seconds, sixty unless set, which `None` turns off. A buffer whose oldest event will not
fit a fragment waits the same way, because building nothing again would change nothing.
*Trade-off:* a regenerated retry can carry events the master already received in a
response whose confirmation was lost, so a master may see an event twice under two
sequence numbers. It never sees one lost, which is the failure that matters more.

**D71 -- Beside the solicited exchange, a read waits, everything else is answered, and
the timer only reports.** While an unsolicited response waits to be confirmed, a read is
held and not answered (rule 16 of the standard's unsolicited rules, as TB2015-002a
amended it, which holds a read behind the initial null response too). The confirmation
retires the response's events and then answers the read, so a poll never reports what
the unsolicited response carried. If the confirmation does not come, the read is answered
at the timeout instead of a retry: the series ends, its events go back to being
unreported, and the read is often the master asking for them. A read held behind the
null response is answered at the timeout too, and the null response is then sent again.
A second read replaces the first; any other request discards a held read, and is
answered at once without ending the wait for the unsolicited confirmation.

The other direction is rule 8: nothing unsolicited, first transmission or retry, is
sent while a solicited response waits for its confirmation. That wait ends at the
confirmation or at `confirm_timeout` (D51). If it ends by timing out, the solicited
response is given up on when the unsolicited one is sent, so a late solicited
confirmation then retires nothing. Events in flight therefore belong to one exchange at
a time and are retired once. Because the wait has to end, `unsolicited=True` with
`confirm_timeout=None` is refused when the session is built.

`initiate()` reports and does nothing else. The one request it may handle is a held
read; it never reaches a control provider, never repeats a control, and never changes an
output, however long the master is silent. `tests/test_master_silence.py` passes
unchanged, and its session tests run again with the timer on and retrying, beside tests
that count the calls to a binding through hours of unconfirmed retries. `OutstationServer`
drives `initiate()` when a connection is admitted, after each thing received, when
`notify()` is called, when the session's own time comes and every
`unsolicited_interval`; the idle timeout is still measured on what arrives, so a master
that neither polls nor confirms is disconnected as before. *Trade-off:* a master that
ignores unsolicited responses has every read answered up to the confirmation timeout
late, which is what the standard asks of the outstation and is why the feature is for a
master that uses it.

**D72 -- A session that takes any master reports to the one it is serving, and only what
that master enabled.** D64 lets a session learn its master from the first frame of a
connection, and D69 sends unsolicited responses to a master. Together the destination is
the master being served. An unsolicited response has no request to take an address from,
so a session with no configured master sends none until a master has spoken on the
connection, and none again from the moment the connection ends: the restart is announced
to the first master to speak, after its first request is answered, and not into a
connection nobody has identified themselves on.

What a master enabled belongs to that master. It stands across a new connection when the
same address is the first to speak on it, exactly as it stands for a configured master,
because a master that reconnects without a restart in between has no reason to enable
again and would otherwise stop being told with nothing to say so. When a different address
speaks first, every class is disabled. That master asked for nothing, and it may be one
that does not confirm unsolicited responses, which D71 would make pay for another
master's request with every read answered late. It enables what it wants, as a master
does after a restart. Whether the restart was announced is still the association's: once
one master has confirmed the announcement it is not sent again to the next, which sees the
restart indication in every response until one of them clears it.

An address is not an identity, and this decision does not pretend otherwise. A peer that
connects under the address of the master that enabled a class is reported to, as it would
be read by and commanded by under D64. What restricts that is what restricts everything
else about an outstation built this way: the listener's TLS allow-list, or the network.
*Trade-off:* a master that reconnects under a different address has to enable again, and
until it does its events wait in the buffers for a poll.

**D73 -- The master lives in this package, and its association does no I/O.**
`py1815.master` is a master for exercising outstations: this one in tests, any other on a
bench. It is here and not in a distribution of its own because it stands on `link`,
`transport` and `application`, which are not published as a stable interface for another
package to depend on. Its core has no runtime dependency, as the rest of the library has
none. `MasterAssociation` is the session turned around: it is handed the octets that
arrived and returns the octets to send, and time is a clock read when a method is called.
A test drives it against a `Session` in one process, through as much protocol time as it
likes, with no socket and no sleep, and the socket lives in one place above it.
*Trade-off:* the owner writes the loop that waits, as the listener does for the session.

**D74 -- Objects are read by a decoder written from the standard, not from the encoders.**
`py1815.decode` holds the layout of every object a response may carry and reads them from
octets. It was written from the standard's object definitions and is tested from octets
written out by hand. Producing it by inverting `py1815.objects` would have been less work
and worth nothing: an encoder and a decoder derived from one another agree through any
mistake they share, and the reason to read an outstation is to learn what it sent. The
same argument limits what the master can show. It shares its framing with the outstation
beside it, so the two agreeing is convenient and is not evidence; the independent masters
and parsers of the interoperability jobs remain what judges the octets.
*Trade-off:* two descriptions of each object, kept honest by tests and not by construction.

**D75 -- A decoder reads as far as it can, and says where it stopped.** An object's width
is the only way to find the object after it, so a group or variation the table does not
hold ends the reading of that fragment. That is reported, with the reason and the octets
left unread, beside every object read before it. It is not raised. A response that is
half understood is still half of what the outstation said, and a tool for evaluating
outstations will meet objects it does not know more often than one built for a known map.
*Trade-off:* a caller has to look at `undecoded` to know a fragment was read in full.

**D76 -- What an outstation did with a request is a result, never an exception.** Every
request returns an `Exchange`: the fragment sent, each fragment received, the objects, the
indications, how it ended and how long it took. A timeout, an error indication and a
refusal are outcomes of asking, and are reported the same way a good answer is. An
exception from the master means the interface was misused or there was no connection to
ask over. A caller evaluating an outstation is asking what it does, and "it did not
answer" is as much an answer as any other.
*Trade-off:* a failure is not loud by itself, so a caller has to check `outcome`.

**D77 -- The master's service is one table of operations, and the console speaks only
that.** `Service.handle` takes a JSON object naming an operation and returns one. A line
socket carries those messages for a test rig, and HTTP carries the same ones for a
browser. The web console holds no logic: it renders what the service reports and sends
what a person asks, so nothing it does is out of reach of a script, and its behavior is
tested at the service with no browser. A request over HTTP is a POST and what happens
unasked arrives as server-sent events, which between them need nothing the standard
library lacks; a WebSocket would have needed a dependency or a protocol implementation
owned here, to carry what two plain HTTP exchanges already carry.
*Trade-off:* the stream is one way, so a request and its answer never share a connection
with the events around them, and a client correlates the two by `id`.

**D78 -- The console listens on this machine, and takes a request only from its own
page.** A master is pointed at real equipment, and a service that drives one is a way
into that equipment. It binds the loopback address unless told otherwise, and told
otherwise it refuses to start without a token that every request then has to carry. That
is not enough by itself, because a browser will carry a request from any site to a port
on the machine it runs on. So a request is refused when its `Origin` is another site,
when it names a host that is not this machine, and when its body is not sent as
`application/json`, which a page elsewhere cannot send without asking first and being
refused. The token is asked of the service, which is every operation and the stream of
what happens, and not of the console's own files: a page cannot put a token on the
stylesheet and script it links to, and those say nothing about any outstation. A container
is the one place the console listens widely by design, since its own network is not the
one its port is published on; there a token is made for the run, or taken from the
environment, or done without when the caller says the port is published to this machine
alone. The console's own page loads nothing from the network, so it works on a lab
network that reaches nothing, and tells nobody that it is running.
*Trade-off:* the fonts of the project's site are named and not fetched, so the console
is set in whatever the machine has when they are not installed.

**D79 -- An event is timed by its reading when the reading says when, and by the
outstation otherwise.** A binding returns a `Reading`, and a `Reading` may carry the time
its value was measured. `poll()` stamped every event with the outstation's own clock, so
that time went nowhere, and the field's documentation said it was the measurement time. A
caller that reads a device on its own schedule and hands the readings over later knows
when each value was taken, and the time `poll()` happens to run is later by the length of
a read and of whatever queue sits between the two. For a sequence of events that
difference is what a timestamp is for.

So an event raised by a reading that gives a time carries that time. Two rules bound it.

*The time is moved onto the outstation's clock.* A master's time write does not set the
host's clock; it sets an offset from it (`set_time`), and everything the outstation reports
is on the clock that offset gives. A source's time is taken from the host's wall clock, so
it gets the same offset. Without that, one outstation's events would sit on two time
bases, the ones a source timed and the ones it did not, and a master could not order them.

*Only a measurement has a measurement time.* The reading's time is used when its quality
is `GOOD`. A value retained from a source that has gone away still has the time it was
last measured, and so does the value of a function that has been disabled. The event in
those cases is the change of standing, which happened when the outstation saw it and not
when the value was taken, so it is timed by the outstation. Stamping a loss of
communications with the time of the last good reading would date the loss to before it
occurred.

A reading that gives no time, and a binding that returns a bare value, are timed by the
outstation as before, so a caller that never set the field sees no change. Counters are
untouched: a freeze is an act of the outstation's, and its time is when it froze.
*Trade-off:* events from one outstation need not be in time order, since a source may
report late. A run of binary events sent with relative times is already broken and given
a new common time whenever the next event does not fit after the last, which is what an
earlier time needs too.

**D80 -- A control is sent once, and a service commands only when started to.** The
master never repeats a control and no task of its own sends one. After a select it sends
the operate only if the outstation echoed every control unchanged and accepted each; a
response that does not arrive is reported as not known, which is not a refusal, and the
caller decides what follows, because only the caller knows whether operating twice is
harmless. A select and its operate hold the association's turn together, so a scan on a
schedule cannot fall between them and void the select. The service refuses every
operation that changes an outstation unless it was started with `--allow-control`:
outputs, counters, the clock, the restart indication, and a request by any function
code that is not a read. The last is the one that matters, since a way to send any
fragment is a way to send an operate. A master is pointed at real equipment in a lab,
and the default has to be the one nobody regrets.
*Trade-off:* a caller who wants a retry writes it, and a demonstration has to be
started with a flag before it can show a control.

**D81 -- What a master does unasked is a list of tasks, decided apart from the
sending.** Settling an outstation on connecting, clearing its restart indication,
setting its clock when asked, enabling unsolicited reporting, and fetching events when
a response says there are some or that some were lost: each is a task that can be
turned off, and `manual=True` turns off every one along with confirmations, because a
test of what an outstation does when nobody tidies up after it cannot have the master
tidying up. One object is shown the indications of each response and says what to
send next. It does no I/O, so the whole of it is tested without a socket, and the
master on a socket and the one wired to a session cannot come to differ. No task is
made due by the answer to its own request: the restart indication and the request for
the time are acted on when they appear and again only after they have cleared, and a
poll whose answer still says events are waiting is not followed by another. The
master therefore never talks to itself, whatever an outstation leaves set. What is due
is done in one turn, in a fixed order, and before anything asked for after the
connection was made. No task commands an output. In the service the two tasks that
write are off unless it was started with `--allow-control`, as the operations they
stand for are (D80). A connection that was made and lost is made again, which is what
lets a master left alone keep its store current through a restart of the outstation.
*Trade-off:* events left waiting after a poll are fetched by the next response that
says so and not at once, so an outstation that reports only part of what it holds is
read more slowly than it could be; a reading service leaves an outstation saying it
restarted; and a connection that could not be made in the first place is still the
caller's to retry.

**D82 -- The master reads named points as start-stop ranges from a Level 3 or 4
outstation, and reads the whole group from a Level 2 one.** A static read by start and
stop is a Level 3 request: IEEE 1815-2012 Table 14-3 gives a Level 2 outstation reads of
groups 1, 10, 20, 21, 30 and 40 with qualifier 0x06 only, Table 14-4 adds the start-stop
qualifiers 0x00 and 0x01 at Level 3, and TB2016-003b Tables 12-3, 12-11, 12-19, 12-21,
12-27 and 12-37 mark the same rows (0x06 from Level 2, or Level 1 for groups 10 and 40;
0x00 and 0x01 from Level 3). So a read of named points to an outstation set to Level 3 or
4 (D122) sends one range header for each run of consecutive indices, in ascending order,
and a read to one set to Level 2, the master's default, asks for every point of each type
named and returns only the points named; the store keeps every value received. The
index-list qualifiers (0x17 and 0x28) are never used for named points: the subset tables
list them for static reads only in the subset-independent column, so no level requires
them, and opendnp3 rejects them. The master used them at first, and the first run against
an independent outstation returned nothing for every such read. The master is tested
against two outstations this project did not write on every pull request, because its
tests against this library's own outstation could not have found this: that outstation
accepts every form. This text corrects an earlier one that said a Level 2 outstation must
accept ranges; the tables say it need not.
*Trade-off:* a Level 2 read of one point costs the response of its whole group, which
for a large group is several frames or fragments, and at Level 3 and 4 scattered indices
cost one header each (5 or 7 octets) where an index list would cost 1 or 2 octets each.
The points come back in ascending order whatever order they were asked in.

**D83 -- The master tries again only a read, and a first connection when asked.** A read
that times out with nothing received is sent again `read_retries` times, under its own
sequence number and with the same octets, as IEEE 1815-2012 4.3 rule 16 has it, so an
outstation that answered the first and was not heard answers the retry from the same
record. Nothing else is sent again: rule 16 forbids it for a direct operate, a delay
measurement, a record of the current time and a time write, and a select, an operate, a
write, a freeze or a restart sent twice may be acted on twice (D80). A read whose answer
has begun to arrive is not sent again, since the outstation is answering it. The count is
zero unless set, which is what the DNP Users Group recommends for a master's application
layer (AN2015-001, 1.6.2) and what a tool that reports an outstation's silence needs: a
retry that succeeds hides that the first request went unanswered. The decision lives in
the association, so a master on a socket and one wired to a session retry alike. A first
connection that cannot be made is likewise tried again only when the caller says for how
long (`connect(wait=...)`); without that the failure is the answer at once, as before, and
`--connect-wait` is now this and not a loop of the command line's own.
*Trade-off:* on a lossy link the caller has to ask for retries, and a read that is
answered after being sent twice reports `retries` and not a timeout, so the loss is in
the result and not in the outcome.

**D84 -- A broadcast ends when it is sent, and the clock is set by the standard's
procedures when asked.** A request to a broadcast address is never answered (IEEE
1815-2012 4.5.1), so its exchange ends as sent the moment it is built, whatever its
function code, and is never sent again. It goes out on the outstation's own connection,
since this master speaks TCP and not UDP; an outstation acts on a broadcast that arrives
that way as on one that arrives by datagram, and reports it with IIN1.0 in its next
response. The address given by default is 0xFFFF, the one the standard says every
outstation takes. Setting the clock by the LAN or the non-LAN procedure (10.3.3) is two
requests decided one at a time, as a select and its operate are: the write is sent only if
the first request was answered without an error indication, and is built at that moment,
from the master's clock and, for non-LAN, half the round trip less the time the outstation
says it held the request. Both requests are made in one turn, so no scan comes between
them. The `write_time` task can follow either procedure and writes the plain time unless
told to, since an outstation that asks for the time need not answer either procedure.
*Trade-off:* the master reads its clock when it builds a request and not when the last
octet leaves the network interface, which the standard's note on the LAN procedure says
costs accuracy; and a broadcast over TCP reaches one outstation, so reaching several is a
broadcast per connection.

**D85 -- Events left waiting after a poll are fetched at once, a bounded number of times,
and the tasks can change while connected.** This replaces the rule of D81 that a poll's own
response never makes another poll due. A response to a poll that still says events are
waiting means the outstation held some back, and they are now fetched by another event
poll at once, up to `event_follow_ups` in a row (three unless set). The count starts again
only when a poll's response says nothing is waiting, or on a new connection, so an
outstation that never clears the bit is polled four times and then left until it does,
instead of being read either never or without end. Zero restores D81's behavior. An
outstation's tasks can be set while it is connected; a task that is due and has been
turned off is not done, while a startup sequence under way finishes, since its integrity
poll may also be due for another reason. The service's `set_tasks` refuses to turn on a
task that writes exactly as `add` does.
*Trade-off:* a misbehaving outstation costs a few extra polls each time the bit is seen to
clear and set again, where under D81 it cost one per response.

**D86 -- A script with no event loop gets the same master, generated and not written
twice.** `py1815.master.sync` runs the asynchronous master on an event loop in a thread of
its own and hands each call to it, so the tasks, unsolicited responses and repeated scans
carry on between a script's calls exactly as they do under asyncio. Its blocking methods
are made from the list of operations and the socket master's coroutines, and a test holds
that list to both: an operation added to one cannot be missing from the other, which two
hand-written interfaces would allow the first time someone forgot. Everything else on an
outstation, the store and the trace included, is read on the loop's thread, so a script
never reads a dictionary while the loop is changing it. A condition given to `wait_for` is
called on that thread with the store itself.
*Trade-off:* the blocking methods carry the asynchronous ones' documentation and
signatures but not a static type of their own, so a type checker sees them as returning
anything.

**D87 -- A capture is written from the trace, a frame to a segment, and not observed.**
`py1815.master.capture` writes classic libpcap files, and a trace is written into one by
`Recorder`: each link frame becomes one TCP segment of an IPv4 connection carried in
Ethernet, at the time the trace recorded it. Each connection the master made is a TCP
stream of its own, between the addresses and ports the socket reported, opened with a
handshake and closed with FIN segments at the time of its last frame. IP and TCP
checksums are computed, because Suricata drops a packet whose checksum fails and would
then look like a parser with no objection. An address that is not IPv4 is written as
127.0.0.1 with its real port, since a stream is told apart by its ports. Writing the file
needs no capture tool, no privileges and no race between starting a capture and starting
the traffic, and the interoperability sweep, which wrote its own file the same way, now
uses this one. A capture's own clock, for a caller that gives no times, counts whole
microseconds, so it does not drift. The file format and every checksum are pinned to
octets worked out by hand.
*Trade-off:* the file is a record of what the master sent and read, not of the network. It
does not show where the operating system split the stream, acknowledgments or
retransmissions, octets that never formed a frame (the trace keeps only frames), or a
connection on which no frame crossed.

**D88 -- A capture reaches a caller through the service, and a file is written as frames
cross.** `capture` is an operation like any other, answered from the trace, so the
console's Save capture button asks the service for it as everything else the console does
is asked (D77) and a script gets the same file with the same words. JSON carries the file
in base64. A trace keeps its last 5000 frames, so a capture of a long run is written as
the run happens instead: `--capture FILE` on `console` and `serve`, and `capture` in the
configuration, put every outstation's frames in one file as they are recorded, each packet
flushed as it is written so a master that is killed leaves a file a dissector can open.
Reading the capture changes nothing at the outstation, so a service that does not command
answers it. A file that cannot be written stops the capture and logs why, and the DNP3
connection carries on: the listener that writes the file runs inside the receive loop,
and a full disk is not a reason to drop an outstation.
*Trade-off:* base64 is a third larger than the file, and the service holds the file in
memory while it answers; the file named on the command line is emptied when the master
starts.

**D89 -- A master that runs for days has bounded memory, rotated files and an audit log.**
Every buffer the master keeps has a fixed limit. A subscriber that falls behind is not
dropped, which used to leave a console showing "Service running" while it received
nothing: its waiting updates are replaced by one `lost` update that says how many were
dropped, and the console reloads. An event stream that has not accepted a write for 60
seconds is closed, so the browser opens a new one. The capture file and an optional log
file rotate by size and keep a set number of older files. A capture rotates only at a
point the recorder marks between frames, and each connection open at that point starts
again with a handshake in the new file, so every file reads on its own. The log records
what the master was started with, each connection made and lost, and every command sent
to an outstation with what was asked and what came of it; a command is recognized by the
same check that refuses it without `--allow-control`, so a new commanding operation is
logged without being listed. An outstation that stays unreachable is logged once when the
retries begin and once an hour after.
*Trade-off:* the master keeps no history of measurements, only of traffic; a connection
cut by a rotation has no FIN in the old file; a subscriber told `lost` has to read
everything again.

**D90 -- The master names a DER's points by address or by the tables' name, and a name
has to be one point.** `py1815.master.profile` reads the map `py1815.profile` resolves,
so a script and the console speak in the profile's terms. A point is named by its
address, as in `AO87`, or by its name in the tables, whole or by its first sentence,
since the tables append a description to many names. The tables give one name to more
than one point: an output and the input that reads it back share theirs, and so do
points in different sections. A name is therefore looked for among the inputs first and
then among the outputs, or among the outputs alone for a write, and a name that still
matches two points is refused with both addresses rather than resolved by a guess. A
function is the points the tables give its enable output's purpose under its heading,
the grouping the outstation uses for D57, around the supports input paired with that
output; any other purpose, such as `Nameplate`, names a group too.
*Trade-off:* a caller who meets an ambiguous name has to fall back to the address.

**D91 -- A write of the profile is a control in engineering units, refused before it is
sent and verified only when asked.** An analog value is divided by the point's multiplier
and sent as the nearest whole number, in the integer variation every Level 2 outstation
takes; a float variation, which the profile has an outstation take unscaled, is sent only
when asked for. A value outside the point's range, a name that is not an output, and a
value of the wrong kind are refused before a frame is built. Everything else is
`operate`'s: one request, sent once, an unanswered one reported as not known (D80), and
refused in a service that does not command. `verify` reads the input that mirrors each
output afterwards and calls it a match within one step of the multiplier, the error that
rounding to a whole transmitted number allows. Enabling a function is a latch of its
enable output followed by a read of the input that reports whether it is enabled.
*Trade-off:* a device that ramps to a new setting may read back short of it, and
`verify` reports that as a mismatch for the caller to judge.

**D92 -- A curve is written in three steps in the order of clause 6.1.3, each only after
the one before it was accepted.** The selector, then the type, the number of points and
the units of X and Y, then X and Y of each point, and then the curve is read back. The
fields and points land in whichever curve the block shows, so a field written after a
refused selector would change the wrong curve, and points written after refused fields
would change a curve an enabled function follows. They go as separate requests and not
one: a select checks every control of a request before any is carried out, so fields
selected beside their selector would be checked against the curve shown before it. The
profile's operations on one outstation are carried out one at a time, so a second caller
cannot move the selector between another's selector and points. Each operation is written
once as a plan that yields one request at a time, so the master on a socket and the one
wired to a session follow it alike.
*Trade-off:* three round trips where one could carry the curve, and a caller's profile
operations wait for each other's.

**D93 -- What an outstation serves is learned by reading, and what cannot be read is
reported as declared.** `der.compare` reads class 0, output status, and then every point
a Device Profile document declares that neither returned. A point no read returned is
absent; a point returned that is not declared is undeclared; class 0 membership is
checked against the class 0 read. An outstation may refuse a whole read for one range
that holds no point it serves (D63), and a profile names many points an outstation may
leave out, so a read of the profile that is refused whole is made again one range at a
time, or one point type at a time to an outstation read a whole group at a time (D82). A
read changes nothing, so making it again is not the repetition D80 forbids. A
point's event class and deadband cannot be asked of an outstation, so they are listed
as the document declares them. A document that declares a document type is refused
before it is parsed: a Device Profile needs none, and an entity declared there is how an
XML document is made to grow without bound.
*Trade-off:* an outstation that serves few of the profile's points is read in many
small requests, and a wrong class or deadband is left for a person to notice.

**D94 -- An evaluation is a list of checks, each a plan with a verdict, and it sends only
what a master may send.** A check is a named procedure written once as a plan of requests
(D92), so `py1815-master evaluate` runs the same check over a socket against a device and
the tests run it in process against a session. A check fails by saying what the
outstation did, and is not applicable when the outstation does not serve what it needs.
A check that writes is run only when the run may command, by the switch the service
uses (D80). The run begins by reading which points the outstation serves, as `der.compare`
does (D93), and a point is supported when it was served, so no conformance statement is
needed. The first set is EPRI's test procedure for the DER profile, which until now ran
only in process against the simulated DER. Run against any device, three things differ
from that suite. A command that is to be refused must be refused and change nothing, but
the status it is refused with is noted and not required, since the outstation chooses
it. What a device takes time to do is read again every half second for a settling time,
where the suite moves a simulated clock. And a function the outstation says it does not
support is checked for that, where the suite knows which functions the simulation has.
A check puts back what one command restores: a switch, a permission, started or
stopped. The number of curves an outstation stores is found by selecting each until one
is refused.
*Trade-off:* a run that commands changes a device's settings and stops and starts it, so
it is for a device on a bench. A check that needs the device itself to be made to do
something, such as raise an alarm, is not in the catalog. Only volt-var and volt-watt
curves are written, since those are the curve types with a sample here.

**D95 -- Misbehavior is named, off by default, and applied to octets outside the
association.** A deviation makes the master break a protocol rule on purpose, so a test can
see whether an outstation rejects what the standard says it must, as the certification
procedures do against a session in process. Each is applied to the octets the association
produced, on their way to the channel, so the association's own code has no branch that
does the wrong thing: with every deviation off, the octets are sent as built, and no flag
left on can bend the conformant path. A frame-level deviation is built and corrupted
here rather than inside the link layer, so the layer that reads a frame is never taught to
write a bad one. They are named: send nothing; repeat a request; speak from a second
master address; corrupt a header or a data-block checksum; truncate a frame; overstate its
length; break the transport sequence; orphan a segment; leave a series unfinished;
withhold a confirmation; confirm late; confirm the wrong sequence; withhold the
confirmation of an unsolicited response. The socket master
and the loopback apply the same ones, and the service's `deviate` turns them on and off.
A deviation that is on always changes what is sent: a frame whose length octet is already
at its highest value cannot overstate it, so that frame loses its last data block instead.
A confirmation deviation acts on the frame that carries the application confirmation and
leaves a link-layer reply sent with it as built. The confirmation of a solicited response
and of an unsolicited one are told apart by the UNS bit and have deviations of their own,
so a check about the events a read returned leaves the confirmation of an unsolicited
response that arrives meanwhile alone. The confirmations `late_confirmation` holds back
are limited in number, the oldest dropped first (D89). The blocking master reads and changes the
deviations on the loop's thread, as it does the store and the trace.
The trace keeps each write as it was made, so a frame that no reader accepts is in the
trace and in a capture with what is wrong with it. The trace reads what the master sent
without the reader a receiver uses, which drops such a frame and holds a short one.
A late confirmation is sent after the master's next request and not after a wait, so it
needs no clock and is the same over a socket and in process: by then the outstation has
taken the request as the failure of the confirmation (IEEE 1815-2012 Table 6-1). An endless
series is a request whose last segment has its final bit clear, which leaves the outstation
assembling; it is not segments sent without end.
*Trade-off:* breaking the transport sequence of a request that fits one segment changes
nothing an outstation rejects, since a lone segment is a complete fragment at any sequence;
it bites a fragment of several segments, which a master seldom sends. A request by
broadcast or by an unknown function is an ordinary operation (`broadcast`, `request`), not
a deviation.

**D96 -- A check that has the master break a protocol rule needs its own permission, and
requires only what a document requires.** `evaluate` gains a set of checks built from the
deviations of D95. They write nothing to the outstation, so `--allow-control` is the wrong
switch for them, and they send it malformed traffic, so they are not run by default
either: a check marked as deviating is reported as not run unless the run was started with
`--allow-deviations`, the way a check that writes is without `--allow-control` (D94). Each
requires what a document states. A frame with a bad checksum or length draws no answer
(IEEE 1815-2012 9.2.4.3; the invalid CRC procedure of section 6.6.2 of the IED
Certification Procedure). A segment that is not a first segment is discarded while nothing
is being assembled, and a first segment replaces a series under way (IEEE 1815-2012 8.2.4,
Table 8-1, as TB2013-003 restates it). Events are kept when the confirmation is withheld,
has the wrong sequence number, or arrives after the next request (IEEE 1815-2012 Table
6-1; sections 8.5.2.2.4, 8.5.3.2.4 and 8.5.4.2.4 of the certification procedure). A check
sends a well-formed read before it deviates and requires an answer, so the silence that
follows is about the deviation. It begins with every deviation off and holds the master
until it ends, so that a deviation left on does not damage its own well-formed reads and
no automatic task or other caller sends a request while its deviation is on or between
its steps; a socket master makes every other task wait for the turn the check holds. The
master's deviations are put back as they were and the master is let go when the check
ends, whether or not the connection is still there, and when a run is cancelled. Two
events can be equal in every field, so events are compared as a count of each and not as
a set. After a damaged frame up to
three well-formed reads are sent before the outstation is said not to have recovered,
because a receiver that waits for the octets a short frame promised takes them from the
next frame. No check is made for a second master address: whether an outstation filters
by source address is optional and stated in its Device Profile (section 6.6.1 of the
certification procedure), so the deviation is a tool and not a verdict.
*Trade-off:* a master cannot make an outstation raise an event, so the event checks work
on the events the outstation happens to hold and are not applicable when it holds none;
and they cannot tell an event with no time from a later one at the same point, so the
last step, that a confirmed event is not reported again, is made only for timed events.

**D97 -- The console runs an evaluation through the service, and keeps saved requests in
the browser.** The Evaluate tab asks the service's `checks` and `evaluate` operations and
holds none of the checks: `evaluate` answers with the report when the last check has
ended and publishes each result as a `check` event, so the page shows a run that takes
minutes without polling. One evaluation runs against an outstation at a time. A check
that writes is run only by a service started to command and is written to the command
log, as every operation that writes is (D80); a check that deviates is run only when the
request allows it (D96). A saved request is a reader's own note, a function code and its
object headers, and not the master's state or the outstation's, so the Requests tab keeps
the list in the browser's storage, sends each through the `request` operation that
already exists, and repeats one on the page's own timer. The service gains nothing to
store and no second way to send a request.
*Trade-off:* a repeated request stops when the page is closed, and a list saved in one
browser is not in another. The master's own repeated scans, which outlive the page, are
still the Commands tab's. An evaluation started from the console writes no capture file,
so its results name their frames in the trace and not packets.

**D98 -- A Device Profile document is laid out for reading by this library's own reader,
with labels made from the element names, and the service answers with the layout as data.**
A Device Profile is XML, and what a person reads is the document it renders to. The DNP
Users Group renders it with a stylesheet, and that stylesheet and the schema are the Users
Group's, with no grant to redistribute them, so this repository carries neither
(D48) and cannot copy the layout or the wording of either. The reader in
`profile.device_profile_view` is therefore written from the shape of the XML alone. It
knows the root element and a handful of names every edition shares: the document header,
the revision history, the three parts a setting is stated in (`capabilities`,
`currentValue`, `methods`), and the lists of points, files and implementation table rows.
Everything else is laid out by its shape: an element with those parts is a row of a table
of settings, elements that repeat are rows of a table with a column for each property,
and anything else is a group laid out the same way in turn. A label is derived
mechanically from the element's name, so `maxReceivedFragmentSize` reads "Max received
fragment size" and a nested value is flattened into text, a minimum and a maximum into
"0 to 65519". Deriving the labels is what lets one reader take every edition of the schema
and a vendor's own extensions, compare local names only since each edition has its own
namespace, and show an element it has never seen instead of dropping it. A table of
published names would have to be the Users Group's, and would go out of date with the
next edition. The reader states nothing the document does not: an absent value is an
empty cell. The document is untrusted, as everything from outside is: a document type
declaration is refused where it starts, so no entity can be defined to expand without
bound or to name something to fetch (D93 refuses the same for the same reason), nothing
the document refers to is followed, and its size, its element count and its nesting depth
are bounded (D89). The service's `der.document` answers with the model, a title, facts
and sections of tables, and not with a page: the console lays the same data out with its
own elements and never sets markup from a string, a script gets the settings and points
as rows, and the page that `py1815-der profile --html` writes is one more rendering of
the model. The operation reads nothing from the outstation and sends nothing to it, so it
is allowed in a service that was not started to command (D80).
*Trade-off:* the labels are the schema's element names made readable and not the Users
Group's published wording, so "Appl config" stands where their document has a fuller
title, and the layout is not the official one: a reader who needs that renders the XML
with the Users Group's stylesheet, which the document still names. A reader that knows
no schema cannot say a document is invalid, and lays out a wrong document as faithfully
as a right one. A file chosen in the console is read by the browser as UTF-8, where the
command decodes a file as it declares.

**D99 -- Unasked, a master asks an outstation to stop unsolicited reporting only when it
is set to use it, and only on connecting.** This is about the startup task. The
`disable_unsolicited` operation sends the request whenever it is asked for. The startup
sequence used to begin with `DISABLE_UNSOLICITED` for every master. The standard has a
master send that request when it is configured to use unsolicited reporting with the
outstation (IEEE 1815-2012 5.1.1.2, rule 1), and an outstation without the feature need
not support the function (4.4.13), so a master that names no class in
`enable_unsolicited` now sends none of its own accord. A master that does name one
sends it on connecting, before anything else, as before, when its `startup` task is on;
with `startup` off it sends the request to enable alone, as it always has. Neither sends
the request to disable when an
outstation reports a restart: the sequence for that has no such request (5.1.1.1.2, rule
2), since an outstation that restarted has disabled unsolicited reporting itself.

The request to disable was also the first exchange of a connection, and so the one that
showed a restart before the integrity poll was made. Without it the poll is first, and a
restart it reports has not been cleared when it was made. The same rule has the poll come
after the clearing, so the poll is made once more, after the restart is cleared, and
after the time is written when the outstation asked for it. This is the one place the
answer to a task's own request makes that task
due again, against the rule of D81. It is bounded as the rest are: the restart is acted on
when it appears and not again until it has cleared, so it costs one poll for each restart,
and a master that does not clear the restart does not poll again for it.
*Trade-off:* connecting to an outstation that has just restarted now takes two integrity
polls where it took a request to disable and one poll. And classes left enabled by an
earlier master, or by this one under other settings, are not disabled by a master no
longer set to use unsolicited reporting; the `disable_unsolicited` operation does that
when asked.

**D100 -- A counter read in a narrow or flagless variation is answered at 32 bits with
flags, and frozen counters are the counters that freeze.** Counters and frozen counters
are kept in 32 bits (the reason is on `FrozenCounterVariation`), and the outstation used
to refuse a read of any other counter variation with `OBJECT_UNKNOWN`. IEEE 1815-2012
requires a Level 2 outstation to parse only variation 0 of groups 20 and 21, so the
refusal was within the subset. It was not consistent, though: variation 1 was answered and
variation 2 refused, and DNP3 IED Certification Procedure 3.1 rev 1, 8.24.2, lets a Level 2
device refuse only on its first read of a type, which for counters is variation 1. The
same section says what to send instead: a device that keeps only 32-bit values answers a
16-bit request with a 32-bit variation, and a variation with flags stands for one without.
So a read of group 20 variation 2, 5 or 6 is answered in variation 1, and a read of group
21 variation 2 or 10 in variation 1 or 9, which falls to variation 1 whenever a flag is
not normal (D55). The Device Profile lists these as requests the outstation parses, with
no response of their own. A frozen counter is reported only for a counter that freezes
(`Point.frozen`): an outstation whose counters do not freeze has no frozen counters, and a
read of group 21 is refused with `OBJECT_UNKNOWN`, where it used to be answered with
nothing and clean indications, as if the type existed and were empty. Such an outstation
also refuses a freeze, as a function it does not implement (`FUNC_NOT_SUPPORTED`), because
a freeze it accepted would store nothing a read could return. The certification
procedure's test for a device without frozen counters, 3.1 rev 1's 8.16.2.2.2, ends at the
refused read, so it asks nothing of a freeze. Its Device Profile lists neither group 21
nor the freeze functions, so the document and the answers agree.
*Trade-off:* a master asking for 16 bits gets 32 and has to parse the wider object, which
a Level 2 master is required to do. A master that freezes every outstation's counters
gets a refusal from one whose counters do not freeze.

**D101 -- A control relay output block with the clear bit set is not supported.** The
clear bit asks an outstation to remove the commands pending for a point and stop any
operation in progress there, and then to start the new one, if one is named (IEEE
1815-2012, Annex A, group 12 variation 1). Support is optional. A device that supports it
has to support it with no operation named, and has to answer `NOT_SUPPORTED` to a
combination it does not support. The IEEE 1815.2 outstation keeps no queue of commands to
remove and runs no operation over time, since every point behaves as latched and pulse
times are ignored. It does not support the bit, and it answers every block that sets it
with `NOT_SUPPORTED`, on select, operate and direct operate alike, as it does the obsolete
queue bit. It used to refuse the bit alone and carry out an operation that came with it,
which ignored the cancellation the master had asked for. The Device Profile lists no clear
support for a binary output, so the two agree. `ControlRelayOutputBlock` still decodes the
bit and the master still builds it, so a provider of its own can support it.
*Trade-off:* a master that sets the clear bit out of habit, with an operation, gets a
refusal where it used to get the operation.

**D102 -- The outstation reports each request it handles once, with the response it sent,
and reports each unsolicited response it sends.** An application that embeds the
outstation and logs or forwards the traffic it serves needs each exchange as fields, with
the connection it arrived on, as the master's `on_exchange` gives them at the other end.
The session reports a request after it has built the response, so the record holds the
octets that were sent. A confirmation is reported as a request with function code 0: the
master sends it, and it draws out the next fragment of a response that spans several, which
is reported with it. A read held behind an unsolicited response (D71) is reported when it
is answered or discarded, so its record holds its answer or says it had none. The
listener discards a held read when the connection it arrived on ends, the listener's
own shutdown included, so the record is not left waiting for a connection that may
never come. A fragment
reported as a protocol anomaly is not reported as a request too, so a monitor that counts
both counts it once. An unsolicited response is reported with `unsolicited` set and no
request, so a log of the outstation's traffic holds the responses its confirmations name.
*Trade-off:* the error response to a request whose object headers could not be read is in
no record; a held read's record can follow the records of requests that arrived after it;
and the observer runs on the session's path for every request, so a slow observer slows
the outstation.

**D103 -- Traffic records follow the versioned DNP3 traffic schema, version 1, of which
the package keeps a public copy, and are built from this library's own reading of each
fragment.** An application that forwards the traffic its outstation serves, or its master
polls, wants consumers to handle it beside traffic captured from the network. A body defined
by a dissector's output inherits its faults: it drops command and output-status values,
misreads the internal indication bits of group 80, and renumbers indices when two groups of
one point type share a fragment. A published, versioned schema (`$id`
`https://dersec.com/schemas/dnp3-traffic/v1`) is instead the contract producers and
consumers both check against: IEEE 1815 indices, every point in wire order, command objects
and events and internal indication writes included, flags, times, the octets of every other
object a request sets, bounds that a 2048-octet fragment never exceeds, and a rejected
fragment that lists nothing. `traffic`
reads fragments with its own walk of the object headers, written from IEEE 1815-2012's object
layouts, not with any capture tool and not with `decode`'s walk, which reads only responses, for
the values a master keeps. The walk takes the layout of every object `decode` also reads from
`decode.LAYOUTS`, so the master and a body read those octets one way, and a test holds the two to
the same size, flags, number and time. It adds the objects only a body reads, and reads the
fields of the command objects that `decode` walks past by size. Those objects stay out of
`decode.LAYOUTS`, whose `Layout` has no double-bit state, no status before a value and no
control code, and whose results are the point types a master keeps; adding them would change
what the master's decoder returns. The envelope is copied into `envelope` rather than imported, to
keep D1. `RequestRecord` carries the outstation's own end of the connection, `local`, so
that both addresses and ports in a body come from the connection and not from a guess. The
contract test is the schema copy, which every body the tests build must validate against,
and test vectors that pair fragments with the bodies the schema defines. *Trade-off:* a new
schema version means updating the copy and the builder together, and the body's `schema`
field tells consumers which version they hold; a fragment carrying object data the walk
cannot size, such as device attributes, is rejected as `malformed`, because the next header
cannot be found.

**D104 -- One catalog names every object group and variation, and the library is checked
against it rather than built from it.** `py1815.catalog` lists every group and
variation of IEEE 1815-2012 Annex A with name, object type and size, in code, because the
library must not read `conformance/ieee-1815-2012.json` at run time (D1 keeps the runtime
free of data files it cannot ship). `scripts/extract_conformance.py` reads Annex A from the
standard, and `tests/test_conformance.py` diffs the catalog against the result. The existing
`GROUP_*` constants, variation enums, `decode.LAYOUTS`, the event sizes and the control
widths stay where they are and a test holds each to the catalog, so work that adds a group
starts from the standard's numbers and cannot disagree with them unnoticed. Four places where
a subclause contradicts itself are corrected by name in the extractor (see
`conformance/README.md`), each with a check that fails when the text is fixed. Annex A
defines no group 114 or 115, and no bulletin is read into the catalog. *Trade-off:* the table
is written twice, in the JSON and in the module, and the test is what keeps them one.

**D105 -- Coverage is read from the tables the code uses, and the subset level is read from
the user's own copy of the subset tables.** `python -m py1815.object_coverage` marks each
variation served, requested and parsed from the outstation's variation tables, the session's
event tables, the device attributes a Level 4 outstation builds (D119), `decode.LAYOUTS`, the
group 0 walk of `decode` (D121) and the control parser, so it cannot drift from the code.
The DNP Users Group's subset tables may not be committed (the subset test reads them from
`PY1815_SUBSET_TABLES` for that reason), so the level column is present only when the command
is given a copy, as `--subset-tables` or that variable, and holds the lowest level whose
tables list the object. *Trade-off:* the report reads private tables of the session and the
outstation, so renaming one fails a test until the report follows.

**D106 -- The outstation is held to a subset level of 2, 3 or 4, set by `level`.**
`DerOutstation(level=...)`, the configuration's `level` and `--level` take a
`SubsetLevel` or the integers 2, 3 and 4, and nothing else: other values, booleans
and strings are refused with an error naming the setting. IEEE 1815-2012 clause 14.7
requires an outstation to be restrictable to the level it claims. `level` is a property
and `at_least(n)` answers whether a feature of level `n` applies, so each level-dependent
feature asks one question. Level 2 behaves as D55 describes. Levels 3 and 4 serve what
the default serves, with the additions and changes D108, D109 and D124 make. The Device
Profile writes `level2`, `level3` or `level4` for the level claimed.
*Trade-off:* a claim of Level 3 or 4 covers every object that level lists, and the library
does not yet serve all of them; `python -m py1815.object_coverage` lists what it serves at
any level.

**D107 -- No level means Level 2 with the profile's additions, and `level2=True` is a
deprecated alias.** The DER profile is built on Level 2 and adds to it (D55), so the
default, `level=None`, claims Level 2 and keeps the additions; only an explicit
`level=2` removes them. Making the default 4 would claim objects the library does not
yet serve. `level2=True` (and the `level2` file key and `--level2`) means `level=2`; the
keyword warns with `DeprecationWarning`, and combining it with another level is an
error. `level2=False` changes nothing. The alias goes after one release.
One of the profile's rules gives way to any level given, 2, 3 or 4: counters are never
cleared under IEEE 1815.2 (D55), but TB2016-003b Table 12-19 requires freeze-and-clear
(function codes 9 and 10) from Level 2, and IEEE 1815-2012 11.9.5.2 has it zero the counter
after the copy. An outstation that claims a level clears; only the default, which claims
the DER profile, keeps its counters. IED Certification Procedure 3.1 rev 1, 8.16.2.2.4 and
8.16.2.2.6, check it.

**D108 -- Level 3 and 4 add reads, each answered in a variation this outstation keeps.**
At `at_least(3)` the outstation answers a read of group 1 variation 1 (in variation 2, which
Table 12-3 footnote a allows, so D5 stands and no packed binary output is added), a read of
group 23 variation 2 (in variation 1, for the reason D100 widens 16-bit counters: the counter
has 32 bits), a read of the current time (group 50 variation 1, qualifier 0x07, a count of
1; Table 12-45) and a read of the internal indications (group 80 variation 1, qualifiers 0x00
and 0x01; Table 12-52). Level 2 and the default refuse all four as unknown objects, as they
did. The time and the indications belong to the session, not to the point map, so `Session`
takes `time_source` and `indications_read` and `DerOutstation.session` sets them from the
level; a session built by hand serves neither unless asked. Index *n* of group 80 is bit *n* of
the two indication octets (A.28.1); an index past 15 is a parameter error, since the standard
names no private indications here. The answer is sent with qualifier 0x00 for either request
qualifier. Reads of each static group by range with variation 0, and of each variation
Table 12-3 to Table 12-37 list, were already answered at every level and are unchanged.
*Trade-off:* a master that reads group 80 learns the indications of the moment before the
response, not the ones the response itself carries, which differ only by the class bits of
the events that response delivers.

**D109 -- Level 3 reports frozen counters and their events without time.** Table 12-21
and Table 12-25 list frozen counters and frozen counter events in the variations without time
at Level 3 (the variations with time are Level 4), and procedure 8.16.2.2.3 of the IED
Certification Procedure reads a Level 3 freeze back as variations 1, 2, 9 or 10. An outstation
at exactly Level 3 therefore reports a frozen counter in variation 1 when a read names no
variation, and a frozen counter event in variation 1 in class polls and unsolicited responses
(`Session(frozen_counter_event_variation=1)`). Level 4 and the default keep the profile's
variations with time. A freeze already buffered a frozen counter event at every level but an
explicit Level 2 (D55), so Level 3 needed no new event generation.

**D110 -- An assignment changes the class of events recorded after it, lasts until a
restart, and leaves buffered events where they are.** The class a point reports in is held
in the outstation, started from the point map and the event policy, and an ASSIGN_CLASS request
changes it. Three questions have answers in the standard and the procedure, and the
outstation follows them.

- *Events already buffered.* An event takes its class when it is created, and a point that
  is reassigned does not have to move events already buffered (IEEE 1815-2012 4.4.14).
  IED Certification Procedure 3.1 rev 1, 8.26.1, allows either, provided each is reported in
  the old or the new class. They stay in the class they were recorded in, so no event is
  moved, reordered or lost by a request. A change the sources made before the request, which
  the outstation has not yet scanned, is recorded first under the old class, so the request
  does not move the point's last change into the new class.
- *Class 0.* A point assigned to class 0 raises no new events (4.4.14; 8.26.1). It stays in
  a class 0 read, because static data is always class 0 and cannot be reassigned. Events it
  buffered earlier may be reported or deleted (8.26.1); they are reported. When the point is
  assigned a class again, its next change is measured from its value at that moment, so a
  change that happened while it reported nothing is not reported afterwards. Procedure steps
  46 to 48 check this. Outputs follow the same rule: TB2016-003b Table 12-49 note b puts
  the static data of every point assigned to class 0, 1, 2 or 3 in a class 0 response, so an
  output assigned to class 0 stays in it, or joins it. Only an output with no class at all,
  which note i lets an outstation leave out of class 0, is not there (D115).
- *Outputs.* An output has one class, the class of its output events (D115), and only
  groups 10 and 40 move it. Assigning its paired input does not.
- *Counters.* A counter has one class, which its counter events (D124) and its frozen counter
  events both use. Assigning it through group 20 or group 21 moves both kinds of event, and
  class 0 stops both.
- *Restart.* A device that does not keep assignments in non-volatile memory returns to its
  default assignments after a restart (4.4.14). This outstation keeps none, so a cold restart
  and a new process both start from the point map's classes. A master sends the assignments
  again, as TB2016-003b expects of a master that assigns classes. The Device Profile does not
  list assign class among the settings preserved through a restart.

*Trade-off:* a master that reassigns a busy point sees its old events under the old class
until it has read them. 4.4.14 advises polling all three event classes straight after an
assign class request for that reason.

**D111 -- The session parses the request and a provider applies it as one unit.**
`Session` takes a `class_provider` beside its freeze and control providers, and keeps no
point map. It reads each group 60 header (variation 1 to 4 for class 0 to 3, qualifier 0x06)
and the point headers up to the next one, and hands every set of the request to the provider
together. `DerOutstation` implements the provider and offers it from Level 3. The provider
checks every set before it changes any point, so a refused request changes nothing, and
the answer is a null response whose `IIN2` says why a refusal happened.

- Level 3 takes groups 1, 20, 21 and 30, and Level 4 adds the output status groups 10 and
  40 and the command groups 12 and 41, which name the output they command (Table 4-12;
  TB2016-003b). Points are named by range, by "all" or by index list, as a read names them.
  Level 4 also takes group 3, the double-bit inputs (Table 12-7; D117).
- Any other group is an unknown object (`IIN2.1`). A point that is not there, or a range that
  runs past the last point, is a parameter error (`IIN2.2`), as in a read.
- A header before the first class header would assign points to no class. TB2021-001 makes that
  optional and the outstation does not offer it, so it is a parameter error, as are a class
  header with another qualifier and a group 60 variation that names no class.
- A set that gives a class to a point that cannot report events leaves that point alone, so
  that "all" can be used without naming the points the tables keep static. A set that gives it
  class 0 is always accepted. An output's class is the class of its output events (D115). A
  set through group 12 or 41 is checked the same way and changes no class, because it
  assigns command events, which are not generated (D116).
- Where sets overlap, the later one wins.

**D112 -- Floating-point variations are Level 4 objects, and carry the value unscaled.**
`level=4` serves group 30 variation 5, group 40 variation 3 and group 32 variations 5 and 7,
which TB2016-003b's subset tables require at Level 4 and no lower level. This replaces the
floating-point half of D2 and of the planning record's D39, which left them to an agreement the
builder did not offer; the integer baseline of both stands. D6 says the library does not scale
values, and the map's multiplier is the one place scaling happens, so the relation between a
point's two forms is fixed here: an integer variation carries the transmitted value (the value
after the multiplier and offset), and a floating-point variation carries the value as the
binding gave it, in engineering units, as the setpoint of group 41 variation 3 already did. A
voltage of 240.0 V with a multiplier of 0.1 is 2400 in variation 1 and 240.0 in variation 5.
The flags are the integer form's, including `OVER_RANGE`, which is judged against the range the
tables give for the transmitted value. Variation 0 and class 0 stay integer, since a master
that names no variation has asked for the baseline that every level requires. A class poll is
answered in the session's `analog_event_variation`, which may be a floating-point one at Level
4 and is refused below it, so Table 12-49's class polls carry whichever variation the caller
chose. Whether a change is an event is decided on the integer form, as before; the event keeps
the unscaled value seen at that moment for the floating-point variations. *Trade-off:* an input
that moves by less than one count of its multiplier is never an event, though a floating-point
master could have seen the movement; the integer form's resolution is the one the tables state.

**D113 -- A 16-bit frozen counter with time is answered in 32 bits at Level 4, and the timed
integer analog events are answered at every level.** Group 21 variation 6 and group 23
variation 6 are Level 4 requests. They are answered in variation 5 of their group, for the
reason D100 gives for the other 16-bit counters: counters are kept in 32 bits and a 16-bit
count of energy wraps within hours. TB2016-003b's response tables for both groups list
variation 5 beside variation 6 at Level 4, so a Level 4 master parses the 32-bit answer, and
DNP3 IED Certification Procedure 3.1 rev 1 accepts a 32-bit answer to a 16-bit read from a
device that keeps only 32-bit values (8.24.2 for frozen counters, 8.25.2.4 step 9 for frozen
counter events, which D108 follows at Level 3); neither section reads variation 6. Group 32
variations 3 and 4 are Level 4 in the tables, and this outstation has always answered them when
named by group, and uses variation 3 by default outside the profile. A lower level does not
refuse them: D55 already lets a master name the fuller variations at Level 2, and refusing at
Level 3 alone would make the levels disagree for no gain. Below Level 4, group 21 variation 6
and group 23 variation 6 are unknown objects. *Trade-off:* a lower level answers objects its
subset does not list, as it did before.

**D114 -- A master reads and writes analog input deadbands at Level 4, and a written deadband
decides the next event until the outstation restarts.** Group 34 variations 1 to 3 are read
with qualifiers 0x06, 0x00 and 0x01 (and by index, as other static groups are) and written with
0x00, 0x01, 0x17 and 0x28, per TB2016-003b Table 12-35. A write is answered with a null
response. Variation 0 is answered in variation 2, the widest integer. Every served analog input
has a deadband, and the configured one (the binding's, the policy's) is the starting value; a
write replaces it, including for a point that reports no events, whose deadband then applies if
it reports events later. The units follow D112 and the formal structures of IEEE 1815-2012
A.18.1 to A.18.3: variations 1 and 2 are unsigned counts in transmitted units, which is where
`EventPolicy` converts to (D66), and variation 3 is in engineering units, converted with the
point's multiplier. A deadband read at or past what a
variation holds is reported as the largest value it holds (IEEE 1815-2012 A.18). A write is all
or nothing: an index that is not a served analog input, a negative or non-numeric float, a
count that disagrees with the objects present or a header the fragment does not hold is a
parameter error and changes nothing. IEEE 1815-2012 11.9.1.3 does not require a deadband to
survive a restart and asks a device that keeps it to say so in the Device Profile. A written
deadband is held in memory only; the restarted outstation uses the configured values, and the
Device Profile lists no settings as kept through a restart. `Session.restart`, which a cold
restart runs, puts them back through the provider's `reset_deadbands`, as it puts classes back. Group 34 is never in class 0. It
holds analog input deadbands only: the deadband of a counter that reports value changes (D124)
comes from the event policy and is not read or written over DNP3. *Trade-off:* a master that
writes deadbands writes them again after each restart, in return for an outstation that holds
no state outside the process.

**D115 -- At Level 4 an output reports an event when its status changes, starting in the
class of its paired input, and class 0 carries the status of every output that has a class.**
Binary output events (g11) and analog output events (g42) are required of a Level 4
outstation (TB2016-003b, Tables 12-13 and 12-41). `poll()` reads each output's status as a
read of group 10 or 40 does and records a change of value or flags, whether a control, the
device or a failing status reader caused it (IEEE 1815-2012, A.7.1.1). There is no
deadband, and every change is kept, as for binary inputs; an analog output's change is judged
on its integer form, as an analog input's is (D112). When one request commands an output
again, the outstation polls before carrying out the later control, so a request that latches an
output on and then off reports both changes, and the inputs mirroring it report both too
(A.7.1.1 and A.21.1 describe an event for each control that changes an output). A request that
commands each output once is polled once, after its last control.

- *Class.* The tables give an output no event class, so it starts in the class of the input
  paired with it, which reports the same change; an output whose paired input reports no
  events starts with none, and an output with no paired input starts in class 3, as a frozen
  counter does where the tables are silent. The event policy does not name outputs. The class
  is held with the inputs' classes and follows D110. It is the output's own from then on:
  IEEE 1815-2012 Table 4-12 gives an output status its own row, so an ASSIGN_CLASS naming
  group 10 or 40 moves the output's events, and one naming the paired input moves the input's
  only. A master that wants both moved names both. An assignment through group 12 or 41
  sets the class of command events (Table 4-12), which are not generated (D116), so it is
  accepted and moves nothing. TB2016-003b Tables 12-11 and 12-37 require ASSIGN_CLASS on
  groups 10 and 40 at Level 4, so D111 already takes them.
- *Class 0.* Table 12-49 note b puts the static data of every point assigned to class 0, 1,
  2 or 3 in a class 0 response. Note i lets an outstation leave g10 and g40 out of class 0,
  and then leave their events out of classes 1 to 3, and A.7.1.1 allows an output event only
  for a point that class 0 reports. So at Level 4 class 0 carries g10v2 and g40v1 for each
  output that has a class: one it reports events in, or class 0 by assignment. An output
  that starts with no class, because its paired input reports no events, is left out under
  note i until a master assigns it a class; assigning it class 0 puts it in the class 0
  response without events. An output assigned to class 0 stops reporting events (4.4.14)
  and stays in class 0, as an input does (D110). A restart returns each output to its
  starting class and class 0 membership. Given a class again, an output reports from its
  value at that moment. Levels 2 and 3 and the default answer class 0 as before.
- *Variations.* A class poll and a variation 0 read answer g11v2 and g42v3, with time.
  g42v3 is an integer, as D112 keeps variation 0 and class 0 of the analog groups; the
  session's `analog_event_variation` applies to analog inputs only. A read by name takes any
  variation of Tables 12-13 and 12-41 that Level 4 lists: g11v1 and v2, and g42v1 to v5 and
  v7. The double-precision g42v6 and v8 are not required at any level and are refused, as
  the double-precision analog input variations are. Floating-point variations carry
  engineering units, as an analog output command and D112 do; class 0 sends g40v1, and
  g40v3 is answered when a read names it (D112).

The Device Profile lists the groups and each output's class.
*Trade-off:* a mirrored status input reports the same change in the same class until one of
the two is reassigned, so a master sees it twice, once as an input and once as an output. A
class 0 read is larger. The absolute time of an event stamped before a master set the clock
is sent as it is: g11 and g42 have no relative-time variation to say the clock was unset.

**D116 -- Command events are not generated, and a read of g13 or g43 is answered with a
null response.** Table 12-17 note a and Table 12-43 note a make generating g13 and g43
optional, and note b has an outstation that reports them and has none return a null
response. A command event reports that a control was attempted, by any master or by the
device, with its status; it is a log entry, and an event is owed for every attempt,
refused or not, once the control is complete (IEEE 1815-2012, A.9.1 and A.22.1). The
outstation records no attempts, and recording them would put every refused control in a
class a master polls. Reads at Level 4 are answered in each variation of the tables
(g13v0 to v2, g43v0 to v5 and v7). The master decodes both groups.
*Trade-off:* a master cannot learn from the outstation that another master commanded an
output. It learns the result from the output event.

**D117 -- A double-bit binary input is the point kind `DBI`, served from Level 4.** The
IEEE 1815.2 tables define no double-bit points, so a tables document lists them under the key
`DBI`, in the same row format as the other kinds, and the loader reads them beside the rest. A
binding returns the point's state as 0, 1, 2 or 3 (INTERMEDIATE, DETERMINED_OFF,
DETERMINED_ON, INDETERMINATE; IEEE 1815-2012 Table 11-14), alone or in a `Reading` with a
quality. A value that is not a whole number from 0 to 3 is reported as INDETERMINATE with COMM_LOST
and is logged, so a master is told the value cannot be trusted. Groups 3 and 4 are Level 4
objects (TB2016-003b Tables 12-7 and 12-9): below Level 4 the outstation serves no `DBI` point, a
read of either group is an unknown object, and the points are in no class 0 or class 1 to 3
response and buffer no event. The class of a point's events comes from its row and the event policy
like any other input's (`DBI` is a kind a policy `defaults` rule may name), and an ASSIGN_CLASS
naming group 3 moves it as D110 describes for a binary input: class 0 stops the point's events
and keeps it in a class 0 read, and a point given a class again reports from its state at that
moment. *Trade-off:* a map
holding `DBI` points at Level 3 or below carries points that nothing serves, and
`coverage()` reports them as absent.

**D118 -- Group 3 is answered with flags unless a point is online and the read names
variation 1; group 4 follows the binary event rules.** Variation 0 is answered with flags,
as it is for binary inputs. Variation 1 is packed, two bits a point with the first point in bits
0 and 1 of the first octet and unused bits zero (IEEE 1815-2012 A.4.1), and it has no flags,
so a point whose quality is anything but plain ONLINE is sent in variation 2 and splits the run
(TB2016-003b Table 12-7, note a). The packed variation has only the range form
(Table 12-8): a read of it by index is an unknown object. An event is generated when the state or
any quality flag changes; one event covers both bits changing together (IEEE 1815-2012 11.9.6).
Events are answered in variation 2 by default and in variation 3 behind group 51 when the clock
had not been set, as binary events are, with the same rules for a run of relative times.
A group 4 read by name is answered only when double-bit inputs are served, and with a null
response when none is buffered (Table 12-9, note a). Packed ranges are split into blocks as if
each point took one octet, which keeps a block inside its budget. *Trade-off:* a range of packed
points near the block size is split earlier than the octets require.

**D119 -- Level 4 serves every required device attribute from what the outstation has and
does.** `DerOutstation` builds a `DeviceAttributes` store at Level 4 and hands it to each
session it makes; below Level 4 group 0 is an unknown object, as it was. Each value is
taken from where it lives: the counts and highest indices of points from the served
points (a group with none reports no points and an index of zero, since IEEE 1815-2012
A.1 states no value for it); "support for events" true for a kind when a served point of
that kind reports in a class or may be given one by ASSIGN_CLASS (D110), which at Level 4
covers binary, double-bit (D117) and analog inputs, counters (D124), frozen counters and
the outputs (D115); "support for frozen analog inputs" false, since group 31 is not
served; the manufacturer, product, versions and serial number from `DeviceInformation`, which the
`identity` configuration fills; the subset attribute (variation 249) from the level, as
`"4:"` with no test year because the library is not certified (A.1.40); the Secure
Authentication version and the number of security statistics as zero unless the session
has Secure Authentication, which reports 5 and the statistics it keeps (D130), and the
data set counts as zero, because none is implemented; variation 211 as text of no characters when there is no
user-specific set, as TB2014-001 corrects A.1.3.2.3 to say (the standard names data type
254, which is a list); the local timing accuracy (217) from
`timing_accuracy_us`, one second by default, since only the host knows its clock; and the
duration of timing accuracy (218) as zero, since nothing waits for a master to send the
time again. The variations that belong to the session, the two fragment sizes and the
limit on binary outputs in a request (variations 240, 241 and 216), come from the
session. The limit is the most control relay output blocks that fit both a request and the
echo that answers it, counted with two-octet indices and counts. The optional variations
196 to 208 and 244 are not offered, so a read of one is an unknown object (TB2013-004b
makes reporting them a configurable option). A response puts each attribute under
qualifier 0x00 with its set as the range, as the example in 5.5.5 does, and the list of
variations under 0x17 with a count of one, as 5.5.6.2 requires. Only set 0 exists: a
read of another set, or with qualifier 0x06 for a variation other than 254 and 255, is a
parameter error. Text is visible ASCII of at most 128 characters, which is what VSTR
holds (TB2017-007a Table 11-4) and keeps one attribute inside the smallest fragment the
outstation can be configured with. A.1 calls the event attributes support, a property of
the device, so an assignment to class 0 leaves them true: the master that made it can
assign a class again. No attribute of set 0 states a point's class or deadband, so nothing a
master changes at run time other than the three names and the fragment size (D120) shows in
the attributes. *Trade-off:* a master cannot learn from the attributes that every point of a
kind has been assigned to class 0. The timing accuracy is a statement the operator makes and
the library cannot check.

**D120 -- A master may write the maximum transmit fragment size and three names, and a
written value does not survive a restart.** Variations 240, 245, 246 and 247 are
writable, as the Level 4 table has them, and a write is answered with a null response. A
request is checked whole before any of it is stored, because 5.5.8 has an unacceptable
value leave the attribute alone and set IIN2.2, and half a request stored would leave a
master unsure which half. A write of a variation that is not writable is an unknown
object; a text that is not visible ASCII, is too long or has another data type, a set
other than 0, or a qualifier other than 0x00 and 0x01 is a parameter error. The
transmit fragment size is the session's `max_response`, so a write changes how the
session fragments its responses from the next response on. It has to be at least the
largest block a read can need plus a response header, because the session refuses a read
whose block is larger than a fragment: the largest static block (1028 octets with the
default block budget), and with a small budget the list of variations or an attribute at
its longest, a written name of 128 characters (139 octets). A session is not built with a
`max_response` below that floor either, and
at most the `max_response` the session was built with, which is the limit an operator
sets under 4.3 rule 1; a master can lower the size and raise it back and no further.
Nothing is stored beyond the process: 5.5.8 does not require a written attribute to
survive a reset, `Session.restart` returns every attribute and the fragment size to the
values they were given, and a new connection keeps them, as it keeps events.
*Trade-off:* a master cannot shrink fragments below the block budget unless the operator
lowers `block_octets`, and a restart forgets a rename a person made.

**D121 -- The master reads a device attribute by the length it states.** `decode` walks
group 0 apart from its layout table, since an attribute's size is in the octets that
follow its header: the data type code, a length octet (256 more for an extended list)
and the value, under a range or an index-prefixed qualifier. The decoded object keeps the
attribute whole, with its data type code, in `attribute`; its `value` is set only where
the attribute is a number, a time or a bit string, so that `value` is never a string or a
list. A data type code this library has no name for is walked past by its length. The
traffic walk reads group 0 the same way and keeps the octets after the header as the
header's `data`; under a size prefix it walks each attribute by the prefix, as it walks any
object that states its size. The Device Profile lists every attribute under its implementation table
at Level 4, because the schema has no element for attributes beyond that.
*Trade-off:* an attribute with a data type this library has no name for is kept as
octets and not interpreted. The requests that read and write attributes are D122's.

**D122 -- The master is told each outstation's subset level, holds to Level 2 until told, and
refuses a request above it.** An outstation has a `level` of 2, 3 or 4 (`SubsetLevel`), given
to `Outstation(level=...)` and `Loopback(level=...)`, as `level` in `add` and in the
configuration, and with `--level`. IEEE 1815-2012 14.7.2 requires a master to be
configurable to avoid the requests an outstation of a lower level cannot parse. The
default is Level 2, the lowest level this library implements: a master that is not told
what an outstation supports sends nothing the standard leaves out of Level 2, and a person
who points it at real equipment chooses to send more. A request that needs more raises
`AboveSubsetLevel` (a `ValueError`, so the service reports it as a `request` error) before
anything is built or sent. The level of a request is read from TB2016-003b's request
tables: a static group read by a variation or a range is Level 3, as are a variation of
groups 22 and 32, group 23, the time, the internal indications and an ASSIGN_CLASS of
binary inputs, counters, frozen counters and analog inputs (Tables 12-3, 12-19, 12-21,
12-23, 12-25, 12-27, 12-31, 12-45 and 12-52); device attributes, deadbands, the groups only
Level 4 defines, and an ASSIGN_CLASS of double-bit inputs or output status are Level 4
(Tables 12-1, 12-7, 12-11, 12-35 and 12-37). A read by index list of a static group, and a
group or variation the tables do not name (such as g10v1, g30v6 or g32v6), are listed at no
level; they are taken to need Level 4, the highest this master knows, so that nothing is
sent that a lower level might not parse. The same holds for a form of read the tables do not
list for a variation: a range of event objects, or group 50 variation 1 asked for whole
(qualifier 0x06), since Table 12-45 lists its read with qualifier 0x07 only. The master holds
one table of the reads listed below Level 4, by group, variation and form, and every read
not in it needs Level 4. A row the tables give from Level 1, such as the class data reads of
group 60 (Table 12-49), needs Level 2. The requests that existed before the level are
not held to it, except that `read` changes form with it (D82); `request` and `broadcast`
send the octets they are given. Attributes are built with the outstation's own attribute
encoding (D119), so both sides agree on it: a number takes the fewest octets of 1, 2 or 4,
and text is visible ASCII of at most 255 characters, the most a length octet holds.
*Trade-off:* the default refuses Level 3 and 4 requests until the level is set, which a
person who knows the outstation is Level 4 has to do once. The level is the operator's
statement and is not read from the outstation. An outstation that accepts index lists
below Level 4 is still not sent one.

**D123 -- The Level 3 and 4 checks apply from a level, and judge a response by what it
decodes to.** A check has the lowest level it applies from, and is `not applicable` below
the outstation's level, so that a run against a Level 2 outstation does not report a
request it was never meant to take as a failure. The checks are interoperability checks in
the style of the rest of the catalog and do not say an outstation conforms to a level. A
check passes when the outstation answers and sets none of the indications for an
unsupported function, an unknown object or a parameter error, and the response has the
form the tables give. The time and the internal indications are compared octet for octet,
since each has one form. Everything else is judged by the decoded objects: a response that
cannot be decoded, or that carries a group the request did not ask for, fails, except that a
relative-time event (g4v3) comes after its common time of occurrence, group 51 (TB2016-003b
Table 12-7 footnote c). A response that stops before its final fragment fails, whatever its
first fragments carried. The list of device attributes is read with no range, so it returns
one list for each attribute set at the set's index (IEEE 1815-2012 A.1.44), and each
attribute a list names is read from that index. The
double-bit check is not applicable to an outstation that serves no double-bit input. The
assignment check assigns a point the class the profile tables already give it, so it
leaves an outstation as it found it. Ranges are only sent to an outstation set to Level 3
or 4, so the checks of reads by variation and by range never reach a Level 2 one (D82).
*Trade-off:* the reads of output events take the events the outstation holds, as an event
poll does, and an empty response passes.

**D124 -- From Level 3, a change in a counter's flags raises a counter event; a change in its
value does too where the event policy turns it on.** IEEE 1815-2012 11.9.5.2 makes counter
events optional, and has a device that supports them raise one whenever any of a counter's
flags change; reporting a change in value is left to the device. TB2016-003b Table 12-49
footnote o says the same of class polls, and Table 12-23 lists reads of group 22 variations 1
and 2 (qualifiers 0x06, 0x07, 0x08) from Level 3. At `at_least(3)` each poll of the inputs
compares a counter's flags with the last reading and buffers a group 22 event holding the
current count and the new flags, in the class the counter's frozen counter events use (the IEEE
1815.2 tables give a counter no class of its own, and an event policy sets both). A counter
with no class raises none. Every flag change is kept, as binary changes are, since the sequence
is the information. Class polls, unsolicited responses and reads of group 22 variation 0, 1 or
2 report it in variation 1, 32 bits with flag: the counters have 32 bits, and IED Certification
Procedure 3.1 rev 1 section 8.25.2.3 step 9 takes variation 1 for a variation 2 read from such
a device. The variations with time (5 and 6) are optional and stay refused. This replaces, from
Level 3, the sentence of D46 that has counter change events never buffered. Level 2 and the
default buffer none, as before; whether footnote o already binds Level 2 was settled by the
maintainer in favor of leaving Level 2 unchanged.

A change in value is an event, from Level 3, only for a counter whose event policy rule sets
`value_changes` (a rule for the point outranks the rule for `CTR`). It is off by default,
because a DER's energy counters change all the time and would fill the buffers with events
a master did not ask for. Section 3.4 of the IED procedure defines a significant change of a
numeric point as one greater than the point's threshold, and lets a running counter define
none and report flag changes only; 11.9.5.2 gives a count moved past an amount since the
last event as one example. So a counter that reports value changes takes the rule's
`deadband`, in engineering units converted with the point's multiplier, as that amount:
a count further than it from the count in the counter's last event (or its first reading) is
an event, and with no deadband every change is. The decision uses that point's values only
(3.4.1, rule 2). The Device Profile gives each counter's event class, a default counter event
variation of 1 and all events reported. Its `reportValueChangeCounterEvents` offers `no`,
`yes` and `basedOnPointIndex` and states which is in force, and each counter's
`reportCounterValueChangeEvents` says `yes` or `no`. The schema has no place for a counter's
deadband; this decision states the algorithm, as rule 3 of 3.4.1 asks.
*Trade-off:* IED procedures 8.17 and 8.25.2.3 are written for counters whose events follow
their value; a device whose counters report flag changes only cannot raise the events with
normal flags they ask for, so the conformance device turns value changes on.

**D125 -- The Device Profile takes, from its caller, which outputs accept a control and whether
connections are filtered by address.** D48 has the document say only what it reads from the
objects it describes, and both facts are held by no object here. A binding's check or apply
function is code, so the builder cannot tell an output whose every control is refused (one
that only reports a status, say) from one that accepts them; before this, every served output
listed the operations of its type whenever the session took controls. And the listener admits
any address, so a filter put in front of it was stated as `allowsAll`. `build` takes
`controllable`, a predicate over the served outputs: one it rejects lists no control
operation. A type whose every output it rejects lists none of its commands: no command rows
in the implementation table, no maximum objects per control request, and, for analog
outputs, no notable addition. When it rejects every output, the document offers no control,
as for a read-only outstation (D65). `Identity.address_filter` names which of the schema's
`tcpConnectionEstablishment` choices (`basedOnIPAddress`, `basedOnListOfIPAddresses`,
`basedOnWildcardIPAddress`, `basedOnListOfWildcardIPAddresses`) the filter is. Each is an
empty element, so the document names no address, because the document is handed on and the
addresses are the site's. The caller names the choice, and a flag does not pick one, because
whether a filter is a list, a wildcard or a single address is the caller's to know. Free text
under `other` was considered and set aside: the schema has a choice for the rule, and a tool
reading the document can check a choice. The defaults keep the document as it was. Considered: reading refusal from the binding
by calling its check, which would run the caller's code to describe it, and which a check
that depends on state would answer differently from one moment to the next. *Trade-off:* two
statements the document takes on trust from its caller, against a document that offers
controls the device refuses.

**D126 -- The Device Profile states the TLS listener's certificate rule as in force when its
caller says the listener serves TLS.** The rule ("over TLS, a client certificate on an explicit
allow-list is required") was among `tcpConnectionEstablishment`'s capabilities, but its current
value was `allowsAll`, or the address filter alone (D125), even for an outstation behind the
TLS listener, which refuses to start without `authorized_peers`. Which listener serves a
session is held by the listener, not by the outstation or the session (D48), so
`Identity.tls` says so. When it is set, the current value holds the TLS rule alone, or, when
there is an address filter too, one `other` rule whose explanation states both, since a master
must then meet both; the current value is an `xs:choice` and holds a single element, so the
two cannot be listed side by side, and the combined rule is offered among the capabilities so
the current value stays one of them. Neither names a certificate or an address. The default keeps the document as it was. Considered:
having `build` take the server, which would couple the document to one listener class while a
caller may run its own. *Trade-off:* one more statement taken on trust from the caller, against
a document that says any address may connect to a listener that refuses all but the masters it
names.

**D127 -- OP-001 compares operating states read in one request.** It read each state point in
a request of its own, and the outstation works out a value when the request arrives, so the
states it compared came from different moments: a device moving from idle to generating
between two reads showed BI18 and BI19 set at once, and failed a check it met at every moment
(#172). `Bench.states` reads the points together and holds each to the same ONLINE requirement
as `Bench.state`. One response is consistent, because the outstation builds its static values in
one pass when the response begins (D33). When the outstation refuses the request whole and the
ranges are read again one by one (D93), the states are no longer from one moment, and the
result notes it. The checks that read a state after a command settles, or read before and
after a change on purpose, keep their separate reads. *Trade-off:* a different request on the
wire for this check, against failing a device for a transition it made while being read.

**D128 -- A TLS policy replaces a default list, never extends it, and refuses what the
platform cannot apply.** The master's TLS settings name the versions, the TLS 1.2 and 1.3
suites, the key-exchange groups and the signature schemes, and a `pqc` mode of TLS 1.3 with
ML-KEM key exchange (FIPS 203) and ML-DSA signatures (FIPS 204) only. A list given is the
whole list, so a setting means what it says and an operator can force one suite or one
group; a list that added to the defaults could not remove a weak entry. Python before 3.15
cannot set the TLS 1.3 suites, the groups or the signature schemes, and a setting that is
asked for and quietly not applied would let a connection the operator meant to forbid go
ahead, so on such a platform the context is refused with an error that names the setting.
OpenSSL drops an unknown TLS 1.3 suite name without an error, so the suites are checked
after they are set. `pqc` requires the master's certificate to carry an ML-DSA key. The
check reads the key's algorithm identifier from the certificate's DER (RFC 5280 4.1) with a
walk of its own, because the standard library does not report it and D1 rules out a parser
from another package. The policy is its own module so the listener can take it too.
Considered: a single OpenSSL cipher string, which reads as one setting but mixes aliases,
exclusions and security levels, and cannot name groups or signature schemes. *Trade-off:*
an operator who names a list must name everything they want, and the policy fields beyond
the versions and TLS 1.2 suites do nothing but refuse on Python before 3.15.

**D129 -- AES and the AES key wrap are implemented here, in pure Python.** Secure
Authentication unwraps session keys with the AES key wrap of RFC 3394 (IEEE 1815-2012
7.6.1.2.1), and the standard library has HMAC and SHA-256 but no AES. D1 rules out a
cryptography package, so `keywrap` carries the FIPS 197 cipher and the RFC 3394 wrap, checked
against the published vectors of both and, through the interoperability check, against an
OpenSSL-based master. The outstation only unwraps: it never encrypts data a master chose. A
session key change needs no authentication, and the only gate in front of the unwrap is a KSQ
that a key status request, also unauthenticated, hands out. So anyone who can reach the
outstation can have it unwrap data of their choosing, once per key status request and key
change they send. The outstation therefore refuses wrapped data outside the sizes a valid key
change can have before unwrapping it: the key length field, two session keys of 16 to 64
octets and the key status last sent, padded to 8 octets, plus the 8 the wrap adds, which is
at most 216 octets (A.45.6.2.2). The key schedule is expanded once per unwrap rather than
once per block. *Trade-off:* table-driven AES in Python is not constant-time, and an attacker
can repeat an unwrap of bounded cost as often as it sends a key change. That gives a timing
attack across a network many observations, though each takes milliseconds of CPU and the
attacker learns the result only as a refusal with no response. A deployment that needs a
validated module, or constant-time AES, must look elsewhere.

**D130 -- Secure Authentication sits between reassembly and dispatch, and its timers run when
a message arrives.** `SecureAuthentication` takes each reassembled request before the session
acts on it and answers with the octets to send, the request to dispatch, or both; the session
keeps the link, transport, sequence numbers and the dispatch it already had, and passes each
fragment it sends back to the authenticator so that a master can challenge it (7.5.3). Like the
session it does no I/O. The reply timeout and the session key interval (7.6.1.4.1, 7.6.1.4.5)
are checked against the injected clock when the next message arrives rather than by a timer of
their own: an expired challenge is discarded and counted as a reply timeout at that point, and
expired keys are refused at that point, which is when either matters. The statistics of Table
7-6 are served as group 121 variation 1 by index range and in every class 0 response (Table
5-1); a statistic that passes its threshold is buffered as a group 122 variation 2 event in one
configured class, class 3 by default, since group 122 belongs to class 1, 2 or 3. Each
statistic keeps only its newest event buffered: unauthenticated traffic moves several
statistics toward their thresholds, and keeping every event would let a sender fill the class
and push out the other events it holds. A restart sets the session keys and sequence numbers
aside and keeps the statistics, which are always retained over a restart (Table 11-19), with
each moving maximum taken again from the current count (7.5.2.2). It is not reported as a
lost connection, since the connection did not go. *Trade-off:* an expiry is noticed late when
nothing arrives, so a reply timeout is counted when the master next speaks rather than two
seconds after the challenge. A master that does not read group 122 between two threshold
crossings of one statistic sees only the later count. The statistics are held in memory, so
they do not survive the process.

**D131 -- Update keys are pre-shared; a request to change one remotely is refused.** The
symmetric and asymmetric update key change methods (7.5.5.5, g120v8 and g120v10 to g120v15)
need an authority this library does not model, and 7.6.1.4.9 lets a device support no remote
method. Each such request is counted as a failed update key change and reported as a security
event. A user certificate (g120v8) or a user status change (g120v10) is answered with error 8
(update key change method not permitted), an update key change request (g120v11) with error 11
(unknown user, since no authority ever added one), and the later messages of the exchange
(g120v13 to g120v15) with error 1. Without an authority there are no roles to
enforce (7.5.5.7): every configured user may perform every critical function. *Trade-off:*
changing an update key means reconfiguring the outstation and every master that shares it.

**D132 -- Challenge data is 16 octets by default.** TB2016-002 3.1.1.4 sets 4 to 64 octets for
the challenge data of g120v1 and g120v5, and the setting accepts that range. Table 7-17's 32
octets are for update key changes, which D131 leaves out. opendnp3 2.1, the independent master
the interoperability check runs against, refuses a key status whose challenge data is longer
than 16 octets, so the default is 16, which every master seen accepts and which is four times
the minimum. *Trade-off:* a master that accepts longer data gets no more than 128 bits of
challenge unless the setting is raised.

**D133 -- An Aggressive Mode request is accepted when its CSQ is the expected one or later.**
7.5.2.3.3 rule e has each Aggressive Mode request carry the next CSQ after the last challenge
or Aggressive Mode request. A master that sends a request the outstation never received has
moved its CSQ on, so the outstation accepts any CSQ from the expected one to 2^31 after it,
then expects the next. An earlier CSQ, which is what a replay carries, fails authentication.
The MAC covers the last challenge the outstation sent and the whole request, so a skipped
number lets nothing through that was not authenticated. *Trade-off:* a gap in the CSQ is not
reported.

**D134 -- Where Table 7-8 leaves a choice, the outstation takes the stricter side.**

- A critical request arriving by broadcast cannot be challenged, so it is not carried out, and
  is reported as an anomaly.
- An error object is sent only while Error Messages Sent stays at or under its maximum
  (7.5.2.4); past it the error is withheld and the request goes unanswered.
- A session key change that fails to unwrap or verify gets no response (TB2016-002 3.1.2.2).
- A key status request from a user not configured is answered with key status AUTH_FAIL and
  key wrap algorithm 0 (TB2016-002 3.1.2.3).
- A lost connection invalidates session keys in use (7.4.1.7.1) and is reported only when
  keys were in use or a challenge was pending.
- Table 7-8 row 11 lets an outstation close the connection when rekeys due to authentication
  failure pass their maximum. This one reports a security event and keeps the connection, since
  the master reconnects at once and the event is what reaches a human.
- The mandatory critical functions of Table 7-7 are always challenged; the optional ones are
  challenged only when configured. CONFIRM cannot be configured: an outstation that treats a
  confirm as critical puts its challenge in the response being confirmed (7.5.2.3.2 e), which
  this one does not do, and a challenge sent on its own collides with that response.

*Trade-off:* a master that relies on the connection closing after repeated rekeys sees it stay
open.

## Layering

Each layer is testable without the ones above it, and the session does no I/O.

- `crc` knows nothing of frames.
- `link` knows nothing of transport segments, and never trusts a length field before its
  checksum verifies. Resynchronization steps past the start octets rather than past the frame a
  failed header claims, because `0x05 0x64` can occur inside the user data of a frame whose
  beginning was lost.
- `transport` segments deterministically and reassembles suspiciously. A sequence gap, an orphan
  continuation, an oversized segment and an endless series are each refused and leave the
  reassembler empty, because continuing a broken series is how two requests become one fragment.
- `application` owns the envelope and stops where the point map begins. A request carrying
  object data is parsed as far as its first object header; walking further needs the width of
  every group and variation, which the map knows and this layer does not.
- `session` holds what is true of a conversation rather than of a frame.
- `keywrap` is AES and the AES key wrap of RFC 3394, and knows nothing of DNP3 (D129).
- `secure_auth` is the outstation's side of Secure Authentication: it decides whether a
  request may be acted on and builds the group 120 responses, and knows nothing of frames,
  segments or what a request does (D130).
- `decode` reads objects and knows nothing of who asked for them.
- `attributes` encodes and decodes the device attributes of group 0 and holds the ones an
  outstation reports; it knows nothing of where a value comes from, and the session
  answers reads and writes from it.
- `master.association` is the session's mirror: what is true of a conversation, from the end
  that asks. Like the session it does no I/O. `master.api` owns the socket, and
  `master.loopback` stands in for one by handing octets straight to a session.
- `master.timesync` decides the two requests of a time synchronization, as `master.controls`
  decides those of a select and operate, and does no I/O.
- `master.sync` is `master.api` for a caller with no event loop. It adds no behavior.
- `master.profile` is the IEEE 1815.2 profile from the master's side: names, scaling,
  functions and curves, each operation a plan of requests that whatever carries them runs.
- `master.deviations` is named misbehavior: it transforms the octets the association
  produced on their way to the channel, and the association never knows.
- `master.bench` is what a check is and how a list of them is run. `master.checks` is the
  catalog, and knows the DER profile. `master.evaluate` is the report and the command.
- `master.service` is the master's operations as JSON, and knows nothing of who is asking.
  The line socket, the HTTP server and the console are each a way to reach it.
- `master.capture` writes pcap files and knows nothing of DNP3. `master.trace` turns the
  frames it kept into that file's segments.
- `profile.device_profile` writes the Device Profile document of an outstation built here,
  from that outstation and its session. `profile.device_profile_view` reads the XML of any
  Device Profile into facts, sections and tables, and writes them as a page. It knows a
  few element names and no schema, and nothing of points, sessions or the wire.
- `catalog` names every object group and variation and knows nothing else. `object_coverage`
  reports what the outstation, session and master do with each, and imports them to read
  their tables.
- `observers` defines the records the listener, the session and the master report to the
  host application, and knows nothing of sockets or frames.
- `tlspolicy` checks a TLS policy and sets it on an `ssl.SSLContext`, and reads a
  certificate's key algorithm from its DER. It knows nothing of DNP3, sockets or which end
  of the connection it serves.
- `envelope` is a copy of a published message envelope, and knows nothing of DNP3 beyond
  its name. `traffic` describes application fragments as the DNP3 traffic schema defines
  them, reading them with its own walk of the object headers and the object layouts `decode`
  shares, and takes the master's exchanges as values without importing the master.

## Testing

**Literal octets, not round trips.** A test that encodes with this library and decodes with it
agrees with itself through swapped addresses, inverted endianness, wrong length semantics or
misplaced block checksums. The framing suite therefore carries a published frame this
implementation reproduces octet for octet, a hand-derived populated frame, and the CRC catalog
check value -- the one assertion an implementation that is self-consistently wrong cannot
satisfy.

The two protocol layers assign FIR and FIN to opposite bits, which is the kind of detail a
self-agreeing test will never catch, so both are pinned to literal octets.

**Interoperability against other implementations.** A peer written from the same reading of the
specification shares its misreadings, so CI reads this library's outstation with a master built
on a separately developed C++ stack (`interop/`, run by the `interop` workflow). Its upstream is
end-of-life, which disqualifies it as a dependency and not as a witness: a frame it parses is a
frame that was correct when it was maintained, and the wire format has not moved. The master
runs in its own Python 3.10 environment, because that is the last interpreter it publishes
wheels for.

Additional masters are worth adding, with the caveat that two interfaces over one core is one
implementation and not two.

**What that job does not cover.** The master it uses stores point values as bare scalars and
discards the quality octet, so the interoperability run checks values and not flags. The
outstation it drives deliberately serves one point offline, and that point reads back as a
number like any other. Quality is pinned by the wire-level tests instead, and closing the gap at
this level needs a peer that exposes quality rather than a change to the harness.

**The certification procedures, section by section.** The DNP Users Group publishes the
procedures a test house follows to certify an outstation. `tests/test_ied_*.py` carries
them out against a Level 2 configuration, each test named for the section it performs,
and `tests/test_ied_coverage.py` lists every section as either tested or not applicable
with the reason. Passing them is this project's own assessment and is not a
certification, which only an authorized test house can grant.

**The DER profile's own test procedure.** EPRI published a test procedure for the
application note IEEE 1815.2 replaced. `tests/test_epri_der_procedures.py` carries it
out against the simulated DER, each test named for the procedure it performs, with the
point pairings read from the tables and not written into the tests. Where the standard
has since changed what the procedure expects, the suite follows the standard and
`tests/test_epri_coverage.py` lists each such departure with its reason.

**The corrections published since the standard.** The Users Group's technical bulletins
and application notes change or clarify what the base standard says.
`tests/test_technical_bulletins.py` checks what each asks of an outstation, named for
the document, and `tests/test_bulletin_coverage.py` lists every one as acted on or as
asking nothing of this outstation, with the reason.

## Roadmap

- ~~The TCP and TLS listener, with D7 and D8.~~ Landed.
- ~~Controls: SELECT, OPERATE, DIRECT OPERATE and DIRECT OPERATE NO ACK, with D10 through D16.~~
  Landed. The outstation commands as well as reports; output status readback is served by the
  caller's provider, per D6.
- ~~Events, classes 1 through 3, read from the buffers, confirmed, and reported through the
  indication bits, with D17 through D27.~~ Landed. `DISABLE_UNSOLICITED` was agreed to when this
  landed, and is now refused by a session without unsolicited responses, as the certification
  procedure expects (D21).
- ~~Responses larger than one fragment, with D28 through D35.~~ Landed. A response too large to
  send at once is a conversation: the master confirms each fragment and the next follows. A provider
  may also say where its own objects end, so a point map too large for one fragment reaches a master
  rather than being refused.
- ~~Unsolicited responses: outstation-initiated traffic with its own retry timer, and
  `ENABLE_UNSOLICITED` becoming something this outstation can agree to.~~ Landed, with D69
  through D71, and off unless a session is built with `unsolicited=True`. The session gained
  a second entry point, `initiate()`, so it still does no I/O, and `OutstationServer` drives
  it. An independent conformance harness now runs the unsolicited procedures against it
  ([Conformance run with dnp3c](conformance.md)). Still to do: running the interoperability
  masters against it, and the planning notes in
  [`planning/UNSOLICITED.md`](planning/UNSOLICITED.md) list what else was left out.
- ~~The point-map loader and an IEEE 1815.2 outstation built from it, with D36 through D47.~~
  Landed as `py1815.profile`: the loader, the builder, a simulated DER and the `py1815-der`
  command. Time synchronization, counters with freezes, and event groups read by name came
  with it, because the profile's implementation table requires them. Still planned in
  [`planning/DER_PROFILE.md`](planning/DER_PROFILE.md): curves and schedules as objects, the
  fleet layout, and a published table for the predecessor profile. The floating-point
  variations are served at Level 4 (D112).
- Conformance testing.

## Open

- Contribution terms: whether to require a DCO, a CLA, or neither.
- Whether the AN2018-001-derived point map ships with the first release. It carries an
  attribution obligation from the reference implementation it is derived from, which needs
  confirming before publication rather than after.
