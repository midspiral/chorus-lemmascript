import { execFileSync } from "node:child_process";

function run(cmd, args) {
  execFileSync(cmd, args, { stdio: "inherit" });
}

console.log("Running quint typecheck...");
run("quint", ["typecheck", "specs/room.qnt"]);

console.log("Running quint scenarios...");
run("quint", [
  "test",
  "specs/room.qnt",
  "--main=room_protocol",
  "--backend=typescript",
  "--max-samples=20",
]);

console.log("Running 1,000-trace simulation with reachability witnesses...");
run("quint", [
  "run",
  "specs/room.qnt",
  "--main=room_protocol",
  "--backend=typescript",
  "--invariant=RoomSafety",
  "--max-samples=1000",
  "--max-steps=25",
  "--seed=0x42",
  "--verbosity=1",
  "--witnesses",
  "editBeforeWelcomeWitness",
  "--witnesses",
  "duplicateTabMergeWitness",
  "--witnesses",
  "silentDropRecoverWitness",
  "--witnesses",
  "offlineMergeWitness",
  "--witnesses",
  "viewerRejectWitness",
  "--witnesses",
  "revokeWitness",
  "--witnesses",
  "convergedWitness",
]);
