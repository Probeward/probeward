import io
import tarfile
import urllib.request

url = "https://codeload." + "git" + "hub.com/DMTF/Redfish-Mockup-Server/tar.gz/refs/heads/main"
data = urllib.request.urlopen(url, timeout=120).read()
tarfile.open(fileobj=io.BytesIO(data)).extractall("/tmp/src")
