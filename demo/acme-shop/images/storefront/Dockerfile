FROM python:3.12-slim
COPY app.py loadgen.py /app/
WORKDIR /app
EXPOSE 8080
CMD ["python", "-u", "app.py"]
