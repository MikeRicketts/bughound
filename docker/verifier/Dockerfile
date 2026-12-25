FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter && install -d -o 10001 -g 10001 /var/lib/bughunter/frozen /run/bughunter /opt/bughunter/hunter
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 hunter/verify.py hunter/sandbox.py hunter/final_check.py hunter/verdict.py hunter/draft_budget.py hunter/proof_manifest.py hunter/auth_proof.py /opt/bughunter/hunter/
COPY --chmod=0444 docker/manager/cases.json /opt/bughunter/cases.json
COPY docker/cases/path-traversal /opt/bughunter/case-sources/path-traversal
COPY docker/cases/idor /opt/bughunter/case-sources/idor
COPY docker/cases/ssrf /opt/bughunter/case-sources/ssrf
COPY docker/cases/command /opt/bughunter/case-sources/command
COPY docker/cases/workflow /opt/bughunter/case-sources/workflow
COPY docker/cases/sql /opt/bughunter/case-sources/sql
COPY docker/cases/notes /opt/bughunter/case-sources/notes
USER 10001:10001
CMD ["python3", "/opt/bughunter/hunter/verify.py"]
