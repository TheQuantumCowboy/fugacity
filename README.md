# Fugacity

**Agent Flight Recorder: tamper evident records of what AI agents actually do.**

> Status: early development. This release reserves the package name. It has no functionality yet.

## What it will do

When an AI agent buys something, signs something, or moves money, someone eventually asks: what happened, and who is responsible? Fugacity records every action an agent takes in a hash-chained log that no one can quietly edit afterward, including the people who run the agent.

Planned features:

- **Agent profiles:** declare the model version, tools, and hard limits an agent runs under
- **Event chain:** every tool call, external input, approval, commitment, and payment, each one hashing the last
- **Limit checks:** spending caps and approval thresholds enforced in code, outside the model
- **Verification:** one command to prove a record hasn't been altered
- **Anchoring:** optional publishing of record hashes to a public transparency log

## Why "Fugacity"

In thermodynamics, fugacity measures how far a real system strays from ideal behavior. This project measures how far a real agent strays from what it was authorized to do.

## License

Apache 2.0
