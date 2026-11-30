FROM python:3.12-slim
RUN useradd -r -u 10001 honeypot
WORKDIR /app
COPY honeypot.py .
RUN mkdir logs && chown honeypot logs
USER honeypot
EXPOSE 2222 2323 8080
CMD ["python", "honeypot.py", "run", "--host", "0.0.0.0", "--quiet"]
