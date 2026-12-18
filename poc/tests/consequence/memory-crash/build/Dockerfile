FROM python:3.9-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY vuln.c /app/vuln.c
RUN gcc -O0 -fno-stack-protector -shared -fPIC -o /app/vuln.so /app/vuln.c
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 8080
CMD ["python", "-u", "app.py"]
