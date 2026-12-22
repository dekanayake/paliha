# ACME Shop media service: unpacks gzip product images with a library that
# statically links zlib (invisible to image scanners).
# v1: zlib 1.2.11 (CVE-2022-37434). v2: --build-arg ZLIB=1.2.13.
FROM python:3.9-slim
ARG ZLIB=1.2.11
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev curl make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL https://github.com/madler/zlib/archive/refs/tags/v${ZLIB}.tar.gz -o zlib.tgz && tar xzf zlib.tgz
RUN cd zlib-${ZLIB} && CFLAGS="-fPIC -O0 -fno-stack-protector" ./configure --static && make libz.a
COPY zvuln.c /src/zvuln.c
RUN mkdir -p /app && gcc -O0 -fno-stack-protector -shared -fPIC -o /app/zvuln.so /src/zvuln.c \
    -I/src/zlib-${ZLIB} /src/zlib-${ZLIB}/libz.a
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 8080
CMD ["python", "-u", "app.py"]
