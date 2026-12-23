FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 docker/egress/proxy.py /opt/bughunter/proxy.py
COPY --chmod=0444 docker/egress/allowlist.txt /opt/bughunter/allowlist.txt
USER 10001:10001
CMD ["python3", "/opt/bughunter/proxy.py"]
