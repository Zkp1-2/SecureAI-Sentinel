"""Collect one time-stamped analyst decision per saved analysis for offline research."""
import csv
import io
from datetime import datetime, timezone

from fastapi import HTTPException, Response
from pydantic import BaseModel, Field


class Decision(BaseModel):
    analysis_id: int = Field(gt=0)
    cvss: float = Field(ge=0, le=10, allow_inf_nan=False)
    epss: float = Field(ge=0, le=1, allow_inf_nan=False)
    kev: bool
    criticality: int = Field(ge=1, le=5)
    exposed: bool
    patch_available: bool
    age_days: int = Field(ge=0, le=100000)
    urgent: bool


def install_decisions(app, storage, case):
    @app.post("/api/decisions", status_code=201)
    def record(data: Decision):
        case(data.analysis_id)
        stamp = datetime.now(timezone.utc).isoformat()
        with storage._connect() as db:
            saved = db.execute(
                "INSERT INTO decisions(analysis_id,recorded,cvss,epss,kev,criticality,exposed,"
                "patch_available,age_days,urgent) VALUES(?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(analysis_id) DO NOTHING RETURNING analysis_id",
                (data.analysis_id, stamp, data.cvss, data.epss, int(data.kev),
                 data.criticality, int(data.exposed), int(data.patch_available),
                 data.age_days, int(data.urgent)),
            ).fetchone()
            if not saved:
                raise HTTPException(409, "A decision already exists for this report.")
        return {"recorded": stamp}

    @app.get("/api/decisions/training.csv")
    def export():
        # Admin-only route. Exclude user names, free text, links, IDs and report payloads.
        fields = "cvss,epss,kev,criticality,exposed,patch_available,age_days,urgent"
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(fields.split(","))
        with storage._connect() as db:
            for row in db.execute(f"SELECT {fields} FROM decisions ORDER BY recorded,analysis_id"):
                writer.writerow([row[k] for k in fields.split(",")])
        return Response(output.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="training.csv"'})
