"""Convert the Sigma rules written for this project to Splunk SPL and Microsoft Sentinel KQL (AWSCloudTrail table)."""
from pathlib import Path

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

ROOT = Path(__file__).resolve().parents[1]
SENTINEL = ProcessingPipeline(name="AWSCloudTrail", items=[ProcessingItem(FieldMappingTransformation({
    "userIdentity.type": "UserIdentityType", "userIdentity.arn": "UserIdentityArn",
    "userIdentity.accessKeyId": "UserIdentityAccessKeyId", "sourceIPAddress": "SourceIpAddress"}))])

for path in sorted([*(ROOT / "rules/own").glob("*.yml"), *(ROOT / "rules/siem").glob("*.yml")]):
    rules = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    (spl,), (kql,) = SplunkBackend().convert(rules), KustoBackend(processing_pipeline=SENTINEL).convert(rules)
    (ROOT / "exports" / f"{path.stem}.spl").write_text(f'sourcetype="aws:cloudtrail" {spl}\n')
    (ROOT / "exports" / f"{path.stem}.kql").write_text(f"AWSCloudTrail\n| where {kql}\n")
