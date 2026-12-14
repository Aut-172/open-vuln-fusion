from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator
from xml.etree import ElementTree

from .base import Connector, FetchedRecord
from ..schema import SourceRecordEnvelope


class CnnvdMappingRequired(RuntimeError):
    pass


@dataclass(frozen=True)
class CnnvdConnector(Connector):
    """Safe CNNVD placeholder: it never invents XML element names."""

    source: str = "cnnvd"
    mapping: dict[str, str] | None = None

    def records_from_xml(self, raw_xml: bytes) -> Iterator[FetchedRecord]:
        if not self.mapping:
            raise CnnvdMappingRequired("CNNVD official XML mapping is required before parsing records")
        root = ElementTree.fromstring(raw_xml)
        record_xpath = self.mapping.get("record_xpath")
        id_xpath = self.mapping.get("id_xpath")
        if not record_xpath or not id_xpath:
            raise CnnvdMappingRequired("CNNVD mapping must define record_xpath and id_xpath")
        for element in root.findall(record_xpath):
            record_id = element.findtext(id_xpath)
            if not record_id:
                continue
            payload: dict[str, Any] = {"cnnvd_id": record_id}
            for field, xpath in self.mapping.items():
                if field.endswith("_xpath") or field == "record_xpath":
                    continue
                value = element.findtext(xpath)
                if value is not None:
                    payload[field] = value.strip()
            yield FetchedRecord(SourceRecordEnvelope(source="cnnvd", record_id=record_id, payload=payload, parser_version="cnnvd-xml"), raw_xml, "application/xml")

