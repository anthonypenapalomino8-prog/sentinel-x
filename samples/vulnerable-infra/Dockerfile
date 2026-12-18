# INTENTIONALLY INSECURE demo Dockerfile for SENTINEL X
FROM python:latest
ADD . /app
RUN pip install flask
EXPOSE 22
CMD ["python", "/app/app.py"]
