"""
Module 5 - Audit Dashboard (Flask).  Reads the SQLite log written by the CLI.

    /                         verdict counts, leak-type stats, vulnerable packages, scan history
    /scan/<id>                every finding of one scan
    /scan/<id>/export.csv     report export
    /scan/<id>/export.json    report export
"""

from flask import Flask, Response, abort, render_template

from sentinelpipe import database, reports

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html",
                           scans=database.list_scans(limit=100),
                           stats=database.leak_type_stats(),
                           packages=database.vulnerable_packages())


@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    result = database.get_scan(scan_id)
    if result is None:
        abort(404)
    return render_template("scan_detail.html", scan=result["scan"], findings=result["findings"])


@app.route("/scan/<int:scan_id>/export.<fmt>")
def export(scan_id, fmt):
    result = database.get_scan(scan_id)
    if result is None or fmt not in ("csv", "json"):
        abort(404)
    body = reports.scan_to_csv(result) if fmt == "csv" else reports.scan_to_json(result)
    mime = "text/csv" if fmt == "csv" else "application/json"
    return Response(body, mimetype=mime,
                    headers={"Content-Disposition": f"attachment; filename=sentinelpipe_scan_{scan_id}.{fmt}"})


@app.route("/favicon.ico")
def favicon():
    return ("", 204)


if __name__ == "__main__":
    app.run(debug=True)
