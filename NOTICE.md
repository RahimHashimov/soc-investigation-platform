# Authorship and licensing scope

**SOC Investigation Platform**  
Portfolio maintainer: **Rahim Hashimov**  
Copyright © 2026 Rahim Hashimov, to the extent copyright is held by him.

## Software license

The original project software is provided under the GNU General Public License,
version 3 only (SPDX: `GPL-3.0-only`). See [LICENSE](LICENSE) for the complete
unmodified license text. This includes the Python implementation, automated
test source, SPL definitions, original deployment and monitoring configuration,
and report-generation code. Original source code examples within the
documentation are also available under these terms.

The project is provided without warranty, as set out in the GPL. Attribution,
license notices, and modification notices must be retained as required by the
GPL. This notice does not impose additional conditions on GPL-covered software.

## Evidence and third-party material

The repository also contains separately identified technical reports,
illustrations, investigation records, normalized telemetry and evaluation
outputs under `docs/`, `evidence/`, `examples/` and `tests/expected/`. Inclusion
of those materials is for demonstration and does not, by itself, grant a
GPL license over third-party data or any rights that the maintainer does not
hold. Independently copyrightable non-software portfolio materials are not
included in the GPL grant; any rights held by the maintainer are reserved.
This separation does not restrict exercise of GPL rights over the software,
its corresponding source, or any source needed to modify and build it.

Original raw evidence, credentials, private network identifiers and private
training CSVs are not distributed. Third-party dependencies and vendor
materials remain subject to their own terms. Vendor and product names are used
for identification; no affiliation or endorsement is implied. Copyright
notices do not assert exclusive rights over third-party material or over
content that is not eligible for copyright protection.

This is an independently maintained, AI-assisted portfolio project. The
license applies only to rights that the maintainer can lawfully grant.

## Historical Sysmon investigation archive

The v6.0 release candidate includes derived aggregate results from independently analyzing the public historical EVTX dataset at https://github.com/0xx0d4y/Malware_Research_EVTX (Amadey - 9c9aa5 Campaign). The source EVTX, XML conversion and full IOC export are not redistributed. The source execution was not performed on this project's local VM. Evidence source attribution is retained in the derived archive audit; the project's independent implementation covers ingestion, correlation, candidate extraction, ticket handling and the API.
