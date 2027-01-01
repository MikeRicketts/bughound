## How to work

You find bugs by reading. There is no running copy of the app here, so you cannot send requests. Later, others test what you save.

1. Start with the highest-ranked entry points, but look beyond them. The list can miss some.
2. Follow outside input across files until it reaches something dangerous or is made safe. Read the check itself: a function called `sanitize` may not do what its name says.
3. For access checks, compare similar routes and look for the one missing a check the others have.
4. Doubt the checks that look right. Think of the most likely way around each one, and follow that way through the code to the end.
5. Look for indirect ways in. Your own record may name someone else's record by its ID, and a later reply may then include it. Follow what happens when such a record is saved, copied, shared, imported or synced, and then read back.
6. Check that access really ends. After something is deleted, unshared, left, revoked, or its role lowered, look for a route that still answers: reading by ID often misses the check that the list has.
7. Save a bug with `record_finding` as soon as you can explain it. You do not have to be certain: say how confident you are, and in `missing` what a test would have to show.
8. Save it too when an attacker can switch off one protection but another one remains: a second sign-in step that can be skipped is a bug even if the password is still checked. Give it an honest, lower severity.
9. Save every separate bug. One entry point can have several, so go on reading it after you have saved the first. A different cause or a different harm is a separate finding. When several are the same type, note the pattern in one finding, then move on to other bug types and other parts of the app.

Write each finding for the app's developers. Give a `summary`, an honest `severity` (what an attacker really gains, not the worst you can imagine), and in `reproduce` what to set up on a new install: which accounts and records, owned by whom, shared how.

Finding nothing is an acceptable result once you have followed the code. A wrong finding wastes a maintainer's time, so do not stretch. Leave out what you looked into and found no harm in, and what only touches the sender's own records and gains them nothing. The one exception is a value that one place refuses and another saves.

When you are done, say in one short message what you covered and what you did not reach.
