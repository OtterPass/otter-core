----------------------------- MODULE OtterSync -----------------------------
(***************************************************************************)
(* An abstract model of Otter's strictly-blind sync protocol.               *)
(*                                                                          *)
(* Cryptographic integrity is an *assumption* of this model: the relay can  *)
(* read, drop, reorder, and replay authenticated records, but it cannot     *)
(* forge a record that verifies under the vault's MerkleIntegrityKey.       *)
(* Merkle inclusion proofs and revision binding are what reduce the real    *)
(* protocol to this model; the model checks that the client-side state      *)
(* machine built on top of them never rolls back, forks, or loses an        *)
(* acknowledged write.                                                      *)
(*                                                                          *)
(* The relay is a sequencer: a commit is accepted only when the committing  *)
(* client is pinned at the relay tip, which is the optimistic-concurrency    *)
(* check the sync service performs. A stale commit is rejected (stutters).  *)
(***************************************************************************)

EXTENDS Naturals, Sequences

CONSTANTS Clients, Items

VARIABLES history, accepted, deliveredHigh, committed

vars == <<history, accepted, deliveredHigh, committed>>

Records == [client: Clients, item: Items]

RecordsOf(h) == {h[i] : i \in 1..Len(h)}
ItemsOf(h) == {h[i].item : i \in 1..Len(h)}

Prefix(h1, h2) ==
    /\ Len(h1) <= Len(h2)
    /\ \A i \in 1..Len(h1): h1[i] = h2[i]

Init ==
    /\ history = <<>>
    /\ accepted = [c \in Clients |-> <<>>]
    /\ deliveredHigh = [c \in Clients |-> 0]
    /\ committed = {}

(***************************************************************************)
(* A client catches up to the relay tip. The guard is the local revision    *)
(* check: a shorter (rolled-back) history is never accepted.                *)
(***************************************************************************)
Sync(c) ==
    /\ Len(accepted[c]) < Len(history)
    /\ accepted' = [accepted EXCEPT ![c] = history]
    /\ deliveredHigh' = [deliveredHigh EXCEPT ![c] = Len(history)]
    /\ UNCHANGED <<history, committed>>

(***************************************************************************)
(* The relay may deliver any *longer* authenticated prefix. This models a   *)
(* malicious relay holding back the tip; it can never make a client accept  *)
(* a shorter prefix.                                                        *)
(***************************************************************************)
Replay(c) ==
    \E k \in 1..Len(history):
        /\ Len(accepted[c]) < k
        /\ accepted' = [accepted EXCEPT ![c] = SubSeq(history, 1, k)]
        /\ deliveredHigh' = [deliveredHigh EXCEPT ![c] = k]
        /\ UNCHANGED <<history, committed>>

(***************************************************************************)
(* A local write is acknowledged only when the client's pinned view is the  *)
(* relay tip. The relay appends one authenticated record; items are unique, *)
(* which bounds the number of commits and gives the liveness property.      *)
(***************************************************************************)
Commit(c, i) ==
    /\ accepted[c] = history
    /\ i \notin ItemsOf(history)
    /\ history' = Append(history, [client |-> c, item |-> i])
    /\ accepted' = [accepted EXCEPT ![c] = history']
    /\ deliveredHigh' = [deliveredHigh EXCEPT ![c] = Len(history')]
    /\ committed' = committed \cup {[client |-> c, item |-> i]}

Next ==
    \/ \E c \in Clients: Sync(c)
    \/ \E c \in Clients: Replay(c)
    \/ \E c \in Clients, i \in Items: Commit(c, i)

Spec ==
    Init
    /\ [][Next]_vars
    /\ (\A c \in Clients: WF_vars(Sync(c)))

(***************************************************************************)
(* Safety                                                                *)
(***************************************************************************)

TypeOK ==
    /\ history \in Seq(Records)
    /\ accepted \in [Clients -> Seq(Records)]
    /\ deliveredHigh \in [Clients -> Nat]
    /\ committed \subseteq Records

Consistency ==
    \A c \in Clients: Prefix(accepted[c], history)

NoRollback ==
    \A c \in Clients: Len(accepted[c]) >= deliveredHigh[c]

NoDroppedWrite ==
    committed \subseteq RecordsOf(history)

NoForkedView ==
    \A c1, c2 \in Clients:
        Prefix(accepted[c1], accepted[c2]) \/ Prefix(accepted[c2], accepted[c1])

ViewsBounded ==
    \A c \in Clients: Len(accepted[c]) <= Len(history)

VisibleItemsAreReal ==
    \A c \in Clients: ItemsOf(accepted[c]) \subseteq ItemsOf(history)

NoDuplicateItems ==
    \A i, j \in 1..Len(history):
        i # j => history[i].item # history[j].item

(***************************************************************************)
(* Liveness: once no further commits are possible, every fairly-scheduled   *)
(* client converges to the relay tip. This is checked in a separate config  *)
(* because TLC liveness checking is more expensive than safety checking.    *)
(***************************************************************************)
Convergence == <>( \A c \in Clients: accepted[c] = history )

=============================================================================
