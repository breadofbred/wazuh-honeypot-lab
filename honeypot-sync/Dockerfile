FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3 openssh-client openssl && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home feeder && install -d -o feeder -g feeder /state /feed
COPY sync.py make-certs.sh /
USER feeder
CMD ["python3", "-u", "/sync.py"]
