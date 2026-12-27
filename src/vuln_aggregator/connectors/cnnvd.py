from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import re
import tarfile
from typing import Iterator
from xml.etree import ElementTree
from zipfile import ZipFile

from .base import Connector, FetchedRecord
from ..schema import envelope_from_payload


class CnnvdMappingRequired(RuntimeError):
    """The published XML layout was not found in the supplied document."""


MAX_XML_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_BYTES = 250 * 1024 * 1024
MAX_TAR_DECOMPRESSED_BYTES = 1024 * 1024 * 1024


def _text(element: ElementTree.Element, name: str) -> str | None:
    value = element.findtext(name)
    return value.strip() if value and value.strip() else None


@dataclass(frozen=True)
class CnnvdConnector(Connector):
    """CNNVD XML description specification (published on the CNNVD website, 2026)."""

    source: str = "cnnvd"

    def records_from_xml(self, raw_xml: bytes) -> Iterator[FetchedRecord]:
        if len(raw_xml) > MAX_XML_BYTES:
            raise ValueError("CNNVD XML document exceeds the size limit")
        if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", raw_xml, re.IGNORECASE):
            raise ValueError("DTD and entities are not allowed in CNNVD XML")
        root = ElementTree.fromstring(raw_xml)
        if root.tag != "cnnvd":
            raise CnnvdMappingRequired("expected official cnnvd XML root")
        items = root.findall("cnnvd_items")
        if not items:
            raise CnnvdMappingRequired("no cnnvd_items elements in official XML document")
        for item in items:
            record_id = _text(item, "cnnvd_id")
            if not record_id or not re.fullmatch(r"CNNVD-\d{4}(?:\d{2})?-\d{4,8}", record_id, re.I):
                raise ValueError("CNNVD item is missing a valid cnnvd_id")
            payload: dict = {"cnnvd_id": record_id, "_document": dict(root.attrib)}
            for tag, key in (("cve_id", "cve_id"), ("name", "title"),
                             ("vendor", "vendor"), ("product", "product"),
                             ("vuln_descript", "description"), ("vuln_type", "vuln_type"),
                             ("published", "published"), ("modified", "modified"),
                             ("patch_url", "patch_url")):
                value = _text(item, tag)
                if value:
                    payload[key] = value
            aliases = [alias.text.strip() for alias in item.findall("aliases/alias") if alias.text and alias.text.strip()]
            if aliases:
                payload["aliases"] = aliases
            severity = item.find("severity")
            if severity is not None:
                payload["severity"] = [{"type": "CNNVD", "technical": _text(severity, "technicalseverity"),
                                         "severity": _text(severity, "overallseverity") or _text(severity, "technicalseverity")}]
            cvss = []
            # The specification describes cvss/cvss_base; its appendix also uses a direct cvss_base.
            for base in item.findall("cvss/cvss_base") + item.findall("cvss_base"):
                cvss.append({"version": _text(base, "cvss_version"), "score": _text(base, "cvss_score"),
                             "vector": _text(base, "cvss_vector")})
            if cvss:
                payload["cvss"] = cvss
            references = []
            for reference in item.findall("references/reference"):
                url = _text(reference, "url")
                if url:
                    references.append({"url": url, "type": _text(reference, "tags")})
            if payload.get("patch_url"):
                references.append({"url": payload["patch_url"], "type": "Patch"})
            if references:
                payload["references"] = references
            pav = item.find("PAV")
            if pav is not None:
                payload["pav_xml"] = ElementTree.tostring(pav, encoding="unicode")
                payload["pav_uris"] = [uri.text.strip() for uri in pav.iter("PAVUri") if uri.text and uri.text.strip()]
            yield FetchedRecord(envelope_from_payload("cnnvd", payload, parser_version="cnnvd-xml-spec-2026"),
                                raw_xml, "application/xml")

    def records_from_zip(self, raw_zip: bytes) -> Iterator[FetchedRecord]:
        with ZipFile(BytesIO(raw_zip)) as archive:
            total = 0
            for member in archive.infolist():
                if not member.filename.lower().endswith(".xml") or member.is_dir():
                    continue
                total += member.file_size
                if member.file_size > MAX_XML_BYTES or total > MAX_ARCHIVE_BYTES:
                    raise ValueError("CNNVD archive exceeds the decompressed size limit")
                yield from self.records_from_xml(archive.read(member))

    def records_from_tar_gz(self, raw_archive: bytes) -> Iterator[FetchedRecord]:
        with tarfile.open(fileobj=BytesIO(raw_archive), mode="r:gz") as archive:
            total = 0
            for member in archive:
                if not member.isfile() or not member.name.lower().endswith(".xml"):
                    continue
                total += member.size
                if member.size > MAX_XML_BYTES or total > MAX_TAR_DECOMPRESSED_BYTES:
                    raise ValueError("CNNVD archive exceeds the decompressed size limit")
                source = archive.extractfile(member)
                if source is None:
                    continue
                yield from self.records_from_xml(source.read())
