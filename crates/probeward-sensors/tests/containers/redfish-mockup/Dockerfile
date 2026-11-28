# The DMTF Redfish mockup server with its public-rackmount1 mockup, for the live Redfish tests.
# The server is downloaded from DMTF's repository when the image is built.
FROM python:3.12-slim
RUN pip install --no-cache-dir requests grequests multipart
COPY fetch.py /tmp/fetch.py
RUN python /tmp/fetch.py && mv /tmp/src/Redfish-Mockup-Server-main /usr/src/app
WORKDIR /usr/src/app
EXPOSE 8000
ENTRYPOINT ["python", "/usr/src/app/redfishMockupServer.py", "-H", "0.0.0.0", "-p", "8000", "-D", "/usr/src/app/public-rackmount1", "-S"]
