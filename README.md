# aws-athena-workgroup-audit

[![ci](https://github.com/moveeeax/aws-athena-workgroup-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/moveeeax/aws-athena-workgroup-audit/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A workgroup is the only cost control Athena has, and it is off by default. Without
`BytesScannedCutoffPerQuery` a single unpartitioned `SELECT *` over a year of logs scans
terabytes and the bill arrives a day later. Without `EnforceWorkGroupConfiguration` the limit,
the result location and the encryption mode are all overridable by whichever client submits the
query, which makes the Terraform that sets them decorative. And `ResultConfiguration` with no
`EncryptionConfiguration` writes query results — a full copy of whatever the query touched — to
S3 as plaintext CSV.

All of it comes back from one `aws athena get-work-group` call. This reads that JSON offline and
names the workgroups that will cost or leak. It never calls AWS, so it runs in CI with no
credentials, next to the Terraform that defines the workgroup.

## Install

```sh
pip install git+https://github.com/moveeeax/aws-athena-workgroup-audit
```

Python 3.11+, standard library only.

## Usage

Dump the workgroups once, audit as often as you like:

```sh
aws athena list-work-groups --region eu-west-1 --query 'WorkGroups[].Name' --output json > /tmp/wgs.json
for w in $(jq -r '.[]' /tmp/wgs.json); do
  aws athena get-work-group --work-group "$w" --region eu-west-1
done > dump/eu-west-1-workgroups.json

aws-athena-workgroup-audit --input dump/
```

```text
SEVERITY  CHECK                     REGION     WORKGROUP              DETAIL
--------  ------------------------  ---------  ---------------------  --------------------------------------------------------------------
HIGH      CONFIG_NOT_ENFORCED       eu-west-1  primary                EnforceWorkGroupConfiguration is false; clients may override the ...
HIGH      NO_QUERY_SCAN_LIMIT       eu-west-1  primary                BytesScannedCutoffPerQuery is not set; a single query can scan wi...
HIGH      NO_RESULT_ENCRYPTION      eu-west-1  primary                ResultConfiguration has no EncryptionConfiguration; query results...
HIGH      NO_KMS_KEY                us-east-1  security-lake          EncryptionOption is SSE_KMS but no KmsKey is set
MEDIUM    METRICS_DISABLED          eu-west-1  primary                PublishCloudWatchMetricsEnabled is false; no CloudWatch signal f...
LOW       DISABLED_WORKGROUP        eu-west-1  legacy-reporting       State is DISABLED but the workgroup still holds configuration

7 workgroups audited, 16 findings (high 8, medium 3, low 5)
Skipped as not applicable: NO_WORKGROUP_SCAN_LIMIT x7, OLD_ENGINE_VERSION x7, ...
```

More:

```sh
# machine-readable, fail the build only on high
aws-athena-workgroup-audit --input dump/ --format json --fail-on high --max-scan-gb 100

# two checks, one allow-listed result bucket
aws-athena-workgroup-audit --input dump/ \
  --only NO_RESULT_ENCRYPTION,NO_QUERY_SCAN_LIMIT --allow-bucket athena-results-prod

# straight from the CLI, no file
aws athena get-work-group --work-group primary | aws-athena-workgroup-audit --require-kms
```

A bundled dump lives in [`examples/dump/`](examples/dump) if you want to see the output before
you touch an account.

## Checks

| id | severity | what it means |
| --- | --- | --- |
| `NO_RESULT_ENCRYPTION` | high | `ResultConfiguration` has no `EncryptionConfiguration`; results land in S3 in plaintext |
| `NO_KMS_KEY` | high | `SSE_KMS`/`CSE_KMS` selected with no `KmsKey` |
| `CONFIG_NOT_ENFORCED` | high | `EnforceWorkGroupConfiguration` is false; the whole configuration is a suggestion |
| `NO_QUERY_SCAN_LIMIT` | high | no `BytesScannedCutoffPerQuery`, or one above `--max-scan-gb` |
| `RESULT_LOCATION_OFF_ALLOWLIST` | high | `OutputLocation` bucket is outside `--allow-bucket` |
| `WEAK_RESULT_ENCRYPTION` | medium | `SSE_S3` where `--require-kms` asks for KMS |
| `NO_WORKGROUP_SCAN_LIMIT` | medium | no per-workgroup limit, with `--require-workgroup-limit` |
| `NO_RESULT_LOCATION` | medium | configuration is enforced but no `OutputLocation` is set |
| `METRICS_DISABLED` | medium | `PublishCloudWatchMetricsEnabled` is false; no signal for scanned bytes |
| `OLD_ENGINE_VERSION` | medium | effective engine generation below `--min-engine` |
| `MISSING_WORKGROUP_NAME` | medium | workgroup entry with no `Name` |
| `NO_EXPECTED_BUCKET_OWNER` | low | `ResultConfiguration` has no `ExpectedBucketOwner` |
| `DISABLED_WORKGROUP` | low | `State` is `DISABLED` but configuration is still there |
| `REQUESTER_PAYS_ENABLED` | low | `RequesterPaysEnabled` is true |

`aws-athena-workgroup-audit --list-checks` prints the same table.

Threshold checks stay quiet unless you ask for them: `WEAK_RESULT_ENCRYPTION` needs
`--require-kms`, `RESULT_LOCATION_OFF_ALLOWLIST` needs `--allow-bucket`, `OLD_ENGINE_VERSION`
needs `--min-engine`, `NO_WORKGROUP_SCAN_LIMIT` needs `--require-workgroup-limit`.

## How it works

Three stages, no AWS SDK anywhere.

**Load.** The AWS CLI emits several different shapes and the loader flattens all of them into one
per-region workgroup model: a bare `{"WorkGroup": {...}}`, a `{"WorkGroups": [...]}` list from
`list-work-groups`, several `get-work-group` documents concatenated in the same file (what the
`for` loop above produces — handled with a `raw_decode` loop, not `json.loads`), a
`{"<region>": <any of the above>}` map, or a directory of any of those. Region comes from a
region-shaped key in the JSON, a `Region` field, or the filename, in that order.

**Check.** Each check is a pure function over the model. A check that cannot apply returns
`None`, which is reported as *skipped*, not as passing — a `list-work-groups` summary carries no
`Configuration`, so saying it is encrypted correctly would be a lie. Spark workgroups
(`PySpark engine version 3`, or any workgroup with `CustomerContentEncryptionConfiguration`) are
exempt from the SQL-only result and scan-limit checks rather than flagged.

**Render.** `table`, `json` or `csv`, with `--severity` as a display floor and `--fail-on` as the
exit-code gate — two separate knobs, so you can print everything and still fail only on `high`.

Exit codes: `0` nothing at or above `--fail-on`, `1` something was, `2` unreadable or non-Athena
input.

## One note

Engine versions are compared numerically, not as strings. `Athena engine version 10` sorts below
`Athena engine version 3` in any lexical comparison, which is the kind of bug that quietly
reports your newest workgroups as the oldest ones. The parser pulls the generation out of the
string and compares integers, and `SelectedEngineVersion: "AUTO"` is ignored in favour of
`EffectiveEngineVersion`.

`NO_WORKGROUP_SCAN_LIMIT` reads a `BytesScannedCutoffPerWorkGroup` field. Athena's own
per-workgroup data usage controls are CloudWatch alarms rather than a field on the workgroup, so
the check is only useful for dumps that carry that key — it is opt-in behind
`--require-workgroup-limit` for exactly that reason.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## License

MIT
