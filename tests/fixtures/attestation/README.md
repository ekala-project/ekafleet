Public sample documents, used to check that the CMS parser reads the
encodings cloud providers really emit. Neither carries a usable trust
path; the verifiers' own tests sign their fixtures with keys generated at
test time.

- `aws-pkcs7-dsa.pem`: an EC2 instance identity document as served by the
  legacy `/latest/dynamic/instance-identity/pkcs7` endpoint (BER with
  indefinite lengths, DSA/SHA-1).
- `azure-attested.b64`: the `signature` of the attested data example in
  the Azure Instance Metadata Service documentation.
