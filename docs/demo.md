# Showing it to someone

Five minutes. Get the captures once, before you travel. After that nothing needs internet.

```bash
./pcaps/real/fetch_real_captures.sh
CYCLOPS_PASSWORD=pick-one cyclops serve --host 0.0.0.0
```

The password is for the console. The page a judge opens on a phone needs none. Phone and
laptop must be on the same network, so bring your own hotspot.

## The five minutes

1. **Cover one eye.** Choose `cobaltstrike-hancitor.pcap` and press *Hide the rest*. Read out
   what we say the hidden side sent, and that the answer is already sealed. Only then press
   *Uncover the other eye*.
2. **Proof.** Ask a judge to scan the code. Their phone now remembers this moment.
3. **Watch.** Add `campus-one-infected.pcap`. It is a real university, with one sick machine
   among the 93 that are busy enough to judge. It gets the only loud alert and is first in the list.
4. **Try to cheat.** Blame another machine for the attack, in front of them:

   ```bash
   sqlite3 var/cyclops.db "update evidence_bundles set payload = replace(payload, '10.32.87.98', '10.32.87.99')"
   ```

   Ask the judge to press *Check the record now*. Their phone says which record no longer fits.
   Put it back with the two addresses swapped, and it is clean again.
5. **Field results.** Leave this open for questions. The misses are on it too.

Practise step 4 once at home. It is the one people remember.

## Questions you will get

**Is this new?** Reading round trips and losses from one side is twenty years old, and we cite
it. What we did not find anywhere is a tool built around working out the missing side and
carrying the doubt into the alert.

**What does it miss?** Traffic that never crosses the tap, QUIC, and malware that chats with
popular sites a few times a day. Most malware gets a quiet note and not an alarm.

**Would it drown us in alerts?** Show the campus table. Every loud alert on a machine nobody
had marked is counted there, including the ones that were real attacks.

**Is it AI?** Two parts are trained: one reads domain names, one orders machines. The second
is never allowed to raise an alarm. Everything else is arithmetic you can check by hand.

**Isn't your model just learning the lab?** Partly, and we measured it. It is in
[research.md](research.md), with the reason our ranking numbers do not depend on it.

**Could you not just fake the check?** Someone who owns the sensor's software could make it
lie about a record's contents. They could not make the blocks fit the fingerprint on the
judge's phone, because the phone works those out itself.

**Why a hash chain and not a blockchain?** One sensor writes and many people check. That needs
signatures and a fingerprint somebody else holds, not a network of miners.
