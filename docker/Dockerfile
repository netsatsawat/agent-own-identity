# The base image is pinned by digest and the 4 Python packages (PyJWT, cryptography, and cryptography's
# own cffi and pycparser) by exact version and hash in lock.txt, so a rebuild installs what produced results/.
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY lock.txt /build/lock.txt
RUN pip install --no-cache-dir --require-hashes -r /build/lock.txt
WORKDIR /w/src
