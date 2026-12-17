"""Services that run or unpack the file."""

from __future__ import annotations

import threading
from typing import Any

from ..config import Config
from ..dates import day, seen
from ..models import BENIGN, MALICIOUS, NEUTRAL, SUSPICIOUS, Echo
from ..net import Client, NotFound, SourceError
from .base import Source, cves, digests, facts, instance_name, uniq


class HybridAnalysis(Source):
    name = "hybridanalysis"
    title = "Hybrid Analysis"
    about = "Falcon Sandbox verdict and threat score"
    key_name = "hybridanalysis"
    accepts = ("sha256",)
    pace = 1
    weight = 0.85

    VERDICTS = {
        "malicious": (MALICIOUS, 0.9),
        "suspicious": (SUSPICIOUS, 0.7),
        "no specific threat": (BENIGN, 0.3),
        "whitelisted": (BENIGN, 0.8),
    }

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get(
            f"https://hybrid-analysis.com/api/v2/overview/{value}",
            headers={"api-key": self.key, "User-Agent": "Falcon Sandbox"},
        )
        verdict = "whitelisted" if reply.get("whitelisted") else str(reply.get("verdict") or "no verdict")
        stance, confidence = self.VERDICTS.get(verdict, (NEUTRAL, 0.0))
        score, family = reply.get("threat_score"), reply.get("vx_family")
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=verdict + (f", threat score {score}/100" if score is not None else ""),
            link=f"https://hybrid-analysis.com/sample/{value}",
            labels=uniq([family]),
            tags=uniq(reply.get("tags")),
            names=uniq([reply.get("last_file_name"), *(reply.get("other_file_name") or [])]),
            hashes={"sha256": value},
            facts=facts(file_type=reply.get("type"), size=reply.get("size")),
            cves=cves(reply.get("tags")),
            last_seen=seen(reply.get("analysis_start_time")),
        )


class Triage(Source):
    name = "triage"
    title = "Triage"
    about = "Sandbox score, family and extracted C2 configuration"
    key_name = "triage"
    pace = 0.5
    weight = 0.88

    def lookup(self, kind: str, value: str) -> Echo:
        auth = {"Authorization": f"Bearer {self.key}"}
        rows = self.get("https://tria.ge/api/v0/search", params={"query": f"{kind}:{value}"}, headers=auth).get("data")
        row = next((r for r in rows or [] if r.get("status") == "reported"), None)
        if not row:
            raise NotFound
        report = self.get(f"https://tria.ge/api/v0/samples/{row['id']}/overview.json", headers=auth)
        sample = report.get("sample") or {}
        score = int((report.get("analysis") or {}).get("score") or 0)
        # The hash may belong to a file dropped by the submitted sample. Only speak for our file.
        targets = [t for t in report.get("targets") or [] if str(t.get(kind, "")).lower() == value]
        if targets:
            score = max(int(t.get("score") or 0) for t in targets)
        scope = targets or report.get("targets") or []
        signatures = [s for t in scope for s in t.get("signatures") or []]
        configs = [e["config"] for e in report.get("extracted") or [] if isinstance(e.get("config"), dict)]
        families = uniq([f for t in scope for f in t.get("family") or []] + [c.get("family") for c in configs])
        if score >= 8:
            stance, confidence = MALICIOUS, score / 10
        elif score >= 5:
            stance, confidence = SUSPICIOUS, 0.6
        else:
            stance, confidence = (BENIGN, 0.3) if score else (NEUTRAL, 0.0)
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"sandbox score {score}/10",
            link=f"https://tria.ge/{row['id']}",
            families=dict.fromkeys(families, 1.0),
            tags=uniq(t for x in scope for t in x.get("tags") or [] if not t.startswith("family:")),
            names=uniq([row.get("filename"), sample.get("target")]),
            hashes=digests(targets[0] if targets else sample),
            facts=facts(size=sample.get("size")),
            techniques={str(t): "" for s in signatures for t in s.get("ttp") or []},
            network=[{"kind": "c2", "value": str(c)} for conf in configs for c in conf.get("c2") or []][:30],
            last_seen=seen(row.get("completed")),
        )


class FileScan(Source):
    name = "filescan"
    title = "FileScan.IO"
    about = "Emulation verdicts with YARA, OSINT and family attribution"
    # Text search: given an MD5 it could return a container that merely mentions it.
    accepts = ("sha256",)
    pace = 0.5
    weight = 0.8

    VERDICTS = {
        "malicious": (MALICIOUS, 0.9),
        "likely_malicious": (MALICIOUS, 0.7),
        "suspicious": (SUSPICIOUS, 0.7),
        "benign": (BENIGN, 0.6),
        "no_threat": (BENIGN, 0.25),
    }

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get("https://www.filescan.io/api/reports/search", params={"query": value})
        rows = [r for r in reply.get("items") or [] if r.get("state") == "success"]
        rows = [r for r in rows if str((r.get("file") or {}).get("sha256", "")).lower() == value]
        if not rows:
            raise NotFound
        order = list(self.VERDICTS)
        row = min(rows, key=lambda r: order.index(r["verdict"]) if r.get("verdict") in order else 99)
        stance, confidence = self.VERDICTS.get(row.get("verdict"), (NEUTRAL, 0.0))
        tags = [t for r in rows for t in r.get("tags") or []]
        family_names = uniq(t["tag"]["name"] for t in tags if t.get("isMalwareFamilyTag"))
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=f"{str(row.get('verdict')).replace('_', ' ')}, {len(rows)} report{'s' * (len(rows) != 1)}",
            link=f"https://www.filescan.io/uploads/{row['scan_init']['id']}/reports/{row['id']}/overview"
            if row.get("scan_init")
            else "https://www.filescan.io",
            families=dict.fromkeys(family_names, 1.0),
            tags=uniq(t["tag"]["name"] for t in tags if not t.get("isMalwareFamilyTag")),
            names=uniq((r.get("file") or {}).get("name") for r in rows),
            hashes={"sha256": value},
            facts=facts(file_type=row["file"].get("mime_type")),
            cves=cves([t["tag"]["name"] for t in tags]),
            last_seen=max(day(r.get("date")) for r in rows),
        )


class Intezer(Source):
    name = "intezer"
    title = "Intezer"
    about = "Genetic code reuse verdict and family"
    key_name = "intezer"
    weight = 0.88

    VERDICTS = {
        "malicious": (MALICIOUS, 0.95),
        "suspicious": (SUSPICIOUS, 0.7),
        "trusted": (BENIGN, 0.85),
        "no_threats": (BENIGN, 0.5),
        "neutral": (NEUTRAL, 0.0),
        "unknown": (NEUTRAL, 0.0),
    }

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self._token = ""
        self._lock = threading.Lock()

    def _auth(self) -> dict[str, str]:
        with self._lock:
            if not self._token:
                reply = self.post("https://analyze.intezer.com/api/v2-0/get-access-token", json={"api_key": self.key})
                self._token = reply.get("result") or ""
            if not self._token:
                raise SourceError("could not obtain an access token")
            return {"Authorization": f"Bearer {self._token}"}

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get(
            f"https://analyze.intezer.com/api/v2-0/files/{value}", headers=self._auth(), missing=(404, 410)
        )
        hit = reply.get("result") or {}
        verdict, family = str(hit.get("verdict") or "unknown"), hit.get("family_name")
        stance, confidence = self.VERDICTS.get(verdict, (NEUTRAL, 0.0))
        return self.echo(
            stance=stance,
            confidence=confidence,
            headline=verdict.replace("_", " ") + (f", {family}" if family else ""),
            link=hit.get("analysis_url") or "https://analyze.intezer.com",
            families={family: 1.0} if family and stance == MALICIOUS else {},
            hashes=digests(hit),
            last_seen=seen(hit.get("analysis_time")),
        )


class JoeSandbox(Source):
    name = "joesandbox"
    title = "Joe Sandbox"
    about = "Deep sandbox verdicts from Joe Sandbox Cloud"
    key_name = "joesandbox"
    weight = 0.88

    VERDICTS = {"malicious": (MALICIOUS, 0.95), "suspicious": (SUSPICIOUS, 0.7), "clean": (BENIGN, 0.4)}

    def ask(self, method: str, **data: str) -> Any:
        reply = self.post(
            f"https://jbxcloud.joesecurity.org/api/v2/analysis/{method}", data={"apikey": self.key, **data}
        )
        return reply.get("data")

    def lookup(self, kind: str, value: str) -> Echo:
        rows = self.ask("search", q=value) or []
        if not rows:
            raise NotFound
        # The search also matches comments and reports, so make sure a run is about this very file.
        for row in rows[:3]:
            info = self.ask("info", webid=str(row["webid"])) or {}
            if str(info.get(kind, "")).lower() != value:
                continue
            runs = info.get("runs") or [{}]
            order = list(self.VERDICTS)
            run = min(runs, key=lambda r: order.index(r["detection"]) if r.get("detection") in order else 99)
            stance, confidence = self.VERDICTS.get(str(run.get("detection")), (NEUTRAL, 0.0))
            threat = str(info.get("threatname") or "")
            return self.echo(
                stance=stance,
                confidence=confidence,
                headline=f"{run.get('detection', 'no verdict')}, {len(rows)} analysis"
                if len(rows) == 1
                else f"{run.get('detection', 'no verdict')}, {len(rows)} analyses",
                link=f"https://www.joesandbox.com/analysis/{info.get('analysisid', row['webid'])}",
                labels=uniq([threat]),
                tags=uniq(info.get("tags")),
                names=uniq([info.get("filename")]),
                hashes=digests(info),
                last_seen=seen(info.get("time")),
            )
        raise NotFound


class Cape(Source):
    """A CAPEv2 server you run or have an account on."""

    name = "cape"
    title = "CAPE"
    about = "Sandbox reports from your own CAPE server"
    weight = 0.85

    def __init__(self, config: Config, client: Client, instance: dict[str, Any]) -> None:
        self.name = instance_name("cape", instance)  # type: ignore[misc]
        super().__init__(config, client)
        self.url = str(instance["url"]).rstrip("/")
        self.verify = bool(instance.get("verify", True))
        self.headers = {"Authorization": f"Token {instance['key']}"} if instance.get("key") else {}

    def lookup(self, kind: str, value: str) -> Echo:
        reply = self.get(f"{self.url}/apiv2/tasks/search/{kind}/{value}/", headers=self.headers, verify=self.verify)
        if reply.get("error") is True:
            raise SourceError("the server has this search turned off")
        tasks = [t for t in reply.get("data") or [] if t.get("status") == "reported"]
        if not tasks:
            raise NotFound
        task = max(tasks, key=lambda t: t.get("id") or 0)
        malscore = float(task.get("malscore") or 0)
        family = task.get("detections") or ""
        if isinstance(family, list):
            family = next((d.get("family", "") for d in family if isinstance(d, dict)), "")
        stance, confidence = (
            (MALICIOUS, 0.95)
            if family
            else (MALICIOUS, 0.7)
            if malscore >= 7
            else (SUSPICIOUS, 0.6)
            if malscore >= 4
            else (NEUTRAL, 0.0)
        )
        return self.echo(
            stance=stance,
            confidence=confidence,
            link=f"{self.url}/analysis/{task['id']}/",
            headline=f"score {malscore:g}/10" + (f", {family}" if family else ""),
            families={family: 1.0} if family else {},
            tags=uniq(task.get("tags_tasks")),
            names=uniq([task.get("target")]),
            hashes=digests(task.get("sample") or {}),
            last_seen=seen(task.get("completed_on")),
        )
