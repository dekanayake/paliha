# v1: PyYAML 3.13, yaml.load (CVE-2017-18342: YAML runs Python).
# v2: --build-arg PYYAML=5.4.1 --build-arg SAFE_YAML=1 (yaml.safe_load).
FROM python:3.9-slim
ARG PYYAML=3.13
ARG SAFE_YAML=0
RUN pip install --no-cache-dir "pyyaml==${PYYAML}" "pg8000==1.31.2"
ENV SAFE_YAML=${SAFE_YAML}
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 8080
CMD ["python", "-u", "app.py"]
