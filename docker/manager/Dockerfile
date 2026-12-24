FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN install -d -o 10001 -g 10001 -m 0755 /var/lib/bughunter/frozen /opt/bughunter/hunter
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 hunter/manager.py hunter/app_log.py hunter/witness_log.py hunter/proof_manifest.py hunter/auth_proof.py hunter/verdict.py /opt/bughunter/hunter/
COPY --chmod=0444 docker/manager/cases.json /opt/bughunter/cases.json
USER 0:0
CMD ["python3", "/opt/bughunter/hunter/manager.py"]
