"""Hourly weather for the device classifier (temperature, solar radiation, clouds).

Source: Open-Meteo forecast API with ``past_days`` (free, no key, CC BY 4.0,
https://open-meteo.com/en/docs). One request covers up to 92 past days, which
is more than the archive keeps, so a refresh every few hours is enough.

Privacy: the configured coordinates are rounded to 2 decimals (~1 km) before
they leave the machine; nothing else is sent.
"""
import json
import time
import urllib.parse
import urllib.request

API = "https://api.open-meteo.com/v1/forecast"
REFRESH_SECONDS = 3 * 3600   # Open-Meteo updates its model runs hourly; 3 h is plenty
PAST_DAYS = 35               # archive keeps 30 days

SCHEMA = """
CREATE TABLE IF NOT EXISTS weather (
    ts INTEGER PRIMARY KEY,      -- start of the hour, Unix seconds (UTC)
    temp_c REAL,                 -- air temperature 2 m
    radiation_wm2 REAL,          -- shortwave (global) radiation, mean of the preceding hour
    cloud_pct REAL
);
"""


def location(cfg):
    """(lat, lon) rounded to ~1 km, or None if not configured / invalid."""
    try:
        lat, lon = float(cfg.get("latitude")), float(cfg.get("longitude"))
    except (TypeError, ValueError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return round(lat, 2), round(lon, 2)


def fetch_open_meteo(lat, lon, opener=urllib.request.urlopen):
    """Download hourly data for the last PAST_DAYS days + today.

    Returns a list of (ts, temp_c, radiation_wm2, cloud_pct).
    Raises RuntimeError with a readable message on HTTP/format problems.
    """
    q = urllib.parse.urlencode({
        "latitude": lat, "longitude": lon,
        "hourly": "temperature_2m,shortwave_radiation,cloud_cover",
        "past_days": PAST_DAYS, "forecast_days": 1,
        "timezone": "UTC", "timeformat": "unixtime",
    })
    try:
        with opener(f"{API}?{q}", timeout=20) as r:
            data = json.loads(r.read().decode())
    except Exception as e:
        raise RuntimeError(f"Open-Meteo request failed: {e} — check internet access from this host")
    h = data.get("hourly") or {}
    ts = h.get("time")
    if not ts:
        raise RuntimeError(f"Open-Meteo answer without hourly data: {str(data)[:200]}")
    cols = [h.get("temperature_2m"), h.get("shortwave_radiation"), h.get("cloud_cover")]
    cols = [c if c and len(c) == len(ts) else [None] * len(ts) for c in cols]
    return list(zip(ts, *cols))


def refresh(conn, cfg, now=None, fetch=fetch_open_meteo, log=print):
    """Refresh the weather table if a location is set and the cache is stale."""
    loc = location(cfg)
    if not loc:
        return False
    now = now or time.time()
    row = conn.execute("SELECT value FROM meta WHERE key='weather_fetched'").fetchone()
    if row and now - float(row[0]) < REFRESH_SECONDS and row_loc_matches(conn, loc):
        return False
    try:
        rows = fetch(*loc)
    except RuntimeError as e:
        log("weather", str(e))
        return False
    conn.executemany("INSERT OR REPLACE INTO weather (ts, temp_c, radiation_wm2, cloud_pct) VALUES (?,?,?,?)", rows)
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('weather_fetched', ?)", (str(now),))
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('weather_loc', ?)", (f"{loc[0]},{loc[1]}",))
    conn.execute("DELETE FROM weather WHERE ts < ?", (now - (PAST_DAYS + 5) * 86400,))
    log("weather", f"cached {len(rows)} hourly values for {loc[0]},{loc[1]}")
    return True


def row_loc_matches(conn, loc):
    row = conn.execute("SELECT value FROM meta WHERE key='weather_loc'").fetchone()
    return bool(row) and row[0] == f"{loc[0]},{loc[1]}"


def weather_range(conn, cfg, t_from, t_to, fetch=fetch_open_meteo, log=print):
    """Hourly weather for [t_from, t_to] for the dashboard/classifier.

    Returns {"available": bool, "lat", "lon", "hourly": [{ts, temp, rad, cloud}]}.
    Location is included (rounded) because the client computes sun times from it.
    """
    loc = location(cfg)
    if not loc:
        return {"available": False, "reason": "no latitude/longitude in config.json"}
    refresh(conn, cfg, fetch=fetch, log=log)
    rows = conn.execute(
        "SELECT ts, temp_c, radiation_wm2, cloud_pct FROM weather WHERE ts >= ? AND ts <= ? ORDER BY ts",
        (t_from - 3600, t_to + 3600)).fetchall()
    return {"available": bool(rows), "lat": loc[0], "lon": loc[1],
            "hourly": [{"ts": r[0], "temp": r[1], "rad": r[2], "cloud": r[3]} for r in rows]}
