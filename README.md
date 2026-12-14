# DARK FOUNDRY — Exposure

Submission for the **Starfield Labs × BAND Dark Factory Hackathon** (Exposure track).

DARK FOUNDRY is a software factory: four BAND Desktop seats that plan, implement,
independently review and verify a service. The service in `stage-N/` is what the factory
built. The factory itself is described in [`FACTORY.md`](FACTORY.md) and
[`mandates/`](mandates/).

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | the factory: seats, design choices, costs, failure handling |
| `mandates/` | one mandate per seat, starting with its harness and model |
| `room.json` | the full BAND room export for the submitted run |
| `usage.json` | tokens the agents used, per model |
| `stage-N/` | the service the factory built at stage N, complete and buildable |

Each `stage-N/` is a complete service for that stage: `Dockerfile`, `RUN.md` and source.
Stage folders are cumulative: `stage-2/` is `stage-1/` carried forward and widened.

## Run a stage

Follow the stage's `RUN.md`. For example:

```sh
docker build -t dark-foundry-stage-1 stage-1
docker run --rm -e PORT=8080 -p 8080:8080 dark-foundry-stage-1
```

The services have no runtime outbound network and keep their state across a restart.
