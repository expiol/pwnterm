# The Server's Own Local Node

Headless `pwnterm daemon` is the control plane, but it also has an initialized
CLI/query engine. Since v3.11.1 it wires that CLI as the daemon's
`LiveController`, so the server itself appears in Fleet as a local brain node.

## What appears in the UI

- A `RuntimeNode` with `transport=local`, `role=brain`, `status=online`.
- Its ID is derived from the hostname, for example `rt_vmi3885648`.
- A matching `cliSnapshots` entry is present, so the Fleet card's **Live CLI**
  button works without enrolling another machine.
- `/api/v1/board` returns both the local node and its snapshot.

## How Live CLI runs

The Web Live CLI sends prompts through `/api/v1/cli/prompt`. The daemon calls
`App.SubmitPrompt`; in headless mode it runs the query engine directly and
mirrors the user/assistant/tool events into the live transcript buffer.

This was verified on the self-hosted server:

- `GET /api/v1/board` returned one runtime: `rt_vmi3885648`, `role=brain`,
  `transport=local`, `status=online`, version `3.11.1`.
- A minimal prompt through the Live CLI produced `user: Reply with exactly OK`
  followed by `assistant: OK`, with the snapshot returning to `busy=false`.

## Relationship to drones and relays

- This local node is the daemon host itself; it is not a `pwnterm drone` and has
  no separate runtime token.
- Remote machines still enroll through SSH zero-port drones or revocable
  `pwn_rt_` tokens.
- The local node can be used as the brain without adding a jumpbox or relay.
