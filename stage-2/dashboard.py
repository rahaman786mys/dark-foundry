"""The operations dashboard of the Exposure service, stage 2.

`GET /dashboard` is served by `app.py`; the page body of the finished dashboard is the
Verifier's work item. This placeholder exposes the controls and containers the page
contract names, loads nothing from another host, and shows no fleet data before the ops
token has been accepted.
"""
from __future__ import annotations

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  body { font: 15px/1.4 system-ui, sans-serif; margin: 2rem; color: #1b1b1b; }
  header { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; }
  input, button, select { font: inherit; }
  #fleet[hidden], [data-testid="dashboard-error"][hidden] { display: none; }
</style>
</head>
<body>
<header>
  <label for="token">Ops token</label>
  <input id="token" name="token" type="password" autocomplete="off"
         data-testid="dashboard-token">
  <button type="button" data-testid="dashboard-open">Open</button>
  <button type="button" data-testid="dashboard-refresh">Refresh</button>
  <label for="ecosystem">Ecosystem</label>
  <select id="ecosystem" data-testid="exposures-ecosystem">
    <option value="">all ecosystems</option>
    <option value="plain">plain</option>
    <option value="wren">wren</option>
    <option value="heron">heron</option>
    <option value="crane">crane</option>
  </select>
</header>
<p data-testid="dashboard-error" hidden>That token is not the ops token.</p>
<main id="fleet" hidden>
  <p>The dashboard body is the Verifier's work item.</p>
  <div data-testid="exposures"></div>
</main>
</body>
</html>
"""


def page() -> bytes:
    """The dashboard page as bytes, served with `text/html; charset=utf-8`."""
    return PAGE.encode("utf-8")
