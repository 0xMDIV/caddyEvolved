"""Builds ui/src/worldmap.json from Natural Earth (public domain).

Usage: python -I scripts/worldmap.py ne_110m_admin_0_countries.geojson ne_50m_admin_0_countries.geojson ui/src/worldmap.json
Shapes come from the 110m file in the Natural Earth projection, countries too
small for it as a point from the 50m file. Antarctica is left out.
"""
import json
import math
import sys

W = 1000


def project(lon, lat):
    # Natural Earth projection (Šavrič et al.), polynomial form.
    l, p = math.radians(lon), math.radians(lat)
    p2 = p * p
    p4 = p2 * p2
    x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)))
    y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))
    s = W / (2 * math.pi * 0.8707)
    return round(W / 2 + x * s, 1), round(1.42 * s - y * s, 1)


def code(p):
    for k in ("ISO_A2", "ISO_A2_EH", "WB_A2"):
        c = p.get(k) or ""
        if len(c) == 2 and c.isalpha():
            return c
    return {"Kosovo": "XK"}.get(p.get("NAME"))


def path(geometry):
    polys = geometry["coordinates"] if geometry["type"] == "MultiPolygon" else [geometry["coordinates"]]
    out = []
    for rings in polys:
        for ring in rings:
            pts = []
            for c in ring[:-1]:
                q = project(c[0], c[1])
                if not pts or q != pts[-1]:
                    pts.append(q)
            if len(pts) > 2:
                out.append("M" + "L".join(f"{x:g},{y:g}" for x, y in pts) + "Z")
    return "".join(out)


def main(small, large, target):
    shapes, points = {}, {}
    for f in json.load(open(small, encoding="utf-8"))["features"]:
        c = code(f["properties"])
        if c and c != "AQ":
            shapes[c] = shapes.get(c, "") + path(f["geometry"])
    for f in json.load(open(large, encoding="utf-8"))["features"]:
        p = f["properties"]
        c = code(p)
        if c and c != "AQ" and c not in shapes:
            points[c] = project(p["LABEL_X"], p["LABEL_Y"])
    ys = [float(q.split(",")[1]) for s in shapes.values() for q in s.replace("M", "L").replace("Z", "").split("L") if q]
    out = {"width": W, "height": math.ceil(max(ys)) + 4, "shapes": dict(sorted(shapes.items())), "points": dict(sorted(points.items()))}
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, separators=(",", ":"))
    print(len(shapes), "Flächen,", len(points), "Punkte, Höhe", out["height"], "min y", min(ys))


main(*sys.argv[1:4])
