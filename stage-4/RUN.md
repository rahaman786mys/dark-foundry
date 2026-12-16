# Exposure, stage 3

Build and start, from this folder, with one command:

```sh
docker build -t exposure-stage-3 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

The service reads `PORT` (default `8080`), binds `0.0.0.0` and answers `GET /health` with
`200 {"status": "ok"}` once ready. It needs no environment beyond `PORT` and no outbound
network at run time. `GET /dashboard` is the operations page: the service serves it without
a token, and the page reads the fleet with the operations token typed into it.

State is an append-only journal at `/app/data/journal.log` inside the container, fsynced
before every response and replayed on startup, so a killed container continues from exactly
the state it answered with. To keep that state across a container that is replaced rather
than restarted, mount a volume at `/app/data`:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/app/data exposure-stage-3
```

Python 3.12, standard library only. The tests in `tests/` run against a live server:

```sh
python -m unittest discover -s tests -v
```
