# Layered Defense Blueprint for Hybrid Cloud Networks - source package

configs/            Reference configurations from the report (Listings 1-5)
  edge-firewall.nft         nftables policy for FW-EDGE        (nft -c -f edge-firewall.nft  to check syntax)
  security-groups.yaml      AWS CloudFormation security groups (aws cloudformation validate-template)
  custom-suricata.rules     Five custom Suricata rules          (suricata -T to test)
  dns-mail-auth-records.txt SPF / DKIM / DMARC examples
  contain_ip.py             SOAR containment script (needs boto3 + nft; test in staging first)
diagrams/           Figure PNGs and hybrid_cloud_topology.drawio (open in draw.io)
final-report/       PDF and Word versions of the report
report-generator/   Scripts that build the report
  python3 figures.py            -> out/*.png and out/hybrid_cloud_topology.drawio  (needs matplotlib)
  node assemble.js              -> Layered_Defense_Blueprint.docx (needs: npm i docx)
  toc.py / run.sh               fill table-of-contents page numbers (needs LibreOffice, pdfplumber)
Place figures.py, build.js, assemble.js in one folder; build.js reads out/*.png.
