FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 docker/common/evidence.py /opt/bughunter/evidence.py
COPY --chmod=0555 docker/witness/server.py /opt/bughunter/server.py
USER 10001:10001
CMD ["python3", "/opt/bughunter/server.py"]
