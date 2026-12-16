# Exposure, stage 1

Build and start, from this folder:

```sh
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

The service reads `PORT` (default `8080`), binds `0.0.0.0` and answers `GET /health` with
`200 {"status": "ok"}` once ready. It needs no environment beyond `PORT`.

State is an append-only journal at `/app/data/journal.log` inside the container, fsynced
before every response and replayed on startup, so a killed container continues from exactly
the state it answered with. To keep that state across a container that is replaced rather
than restarted, mount a volume at `/app/data`:

```sh
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/app/data exposure-stage-1
```

Python 3.12, standard library only. The tests in `tests/` run against a live server:

```sh
python -m unittest discover -s tests -v
```
