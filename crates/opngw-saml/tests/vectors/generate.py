# Test vectors for opngw-saml from independent implementations (lxml, signxml). Run:
#   uv run --with lxml --with signxml --with cryptography python generate.py <directory>
import base64, datetime, json, random, sys
from pathlib import Path
from lxml import etree
from signxml import XMLSigner, methods
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
rnd = random.Random(20261124)

# ---- canonicalization
NAMES = ["a", "b", "c", "Item", "x-y", "z.1"]
URIS = ["urn:a", "urn:b", "http://example.com/ns#x", "urn:c"]
PREFIXES = ["p", "q", "r", "ns1"]
TEXT = ["", "t", " sp ", "a&amp;b", "&lt;x&gt;", "q\"'", "&#13;", "\n  ", "ä€😀", "&#x9;tab"]
def attr_value(): return rnd.choice(["v", "a&amp;b", "&lt;", "it's", "&quot;", "&#10;", "\t", "ü", ""])
def element(depth, scope, default):
    scope = dict(scope); decl = []
    for p in PREFIXES:
        if rnd.random() < .25:
            u = rnd.choice(URIS); scope[p] = u; decl.append(f'xmlns:{p}="{u}"')
    if rnd.random() < .25:
        default = rnd.choice(URIS + [""]); decl.append(f'xmlns="{default}"')
    rnd.shuffle(decl)
    pre = rnd.choice([""] + list(scope)); name = (pre + ":" if pre else "") + rnd.choice(NAMES)
    attrs, seen = [], set()
    for _ in range(rnd.randint(0, 4)):
        ap = rnd.choice([""] + list(scope) + ["xml"]); local = rnd.choice(["lang"] if ap == "xml" else NAMES)
        key = (scope.get(ap, ap), local)
        if key in seen: continue
        seen.add(key); q = rnd.choice("\"'"); v = attr_value()
        if q == "'" and "'" in v: q = '"'
        attrs.append(f'{ap + ":" if ap else ""}{local}={q}{v}{q}')
    parts = decl + attrs; rnd.shuffle(parts)
    body = "".join(rnd.choice([lambda: rnd.choice(TEXT), lambda: element(depth + 1, scope, default)])()
                   for _ in range(rnd.randint(0, 4))) if depth < 5 else ""
    head = "<" + " ".join([name] + parts)
    if not body and rnd.random() < .5: return head + "/>"
    return f"{head}>{body}</{name}>"
vectors = []
while len(vectors) < 400:
    text = element(0, {}, "")
    if len(text) > 4000: continue
    inclusive = rnd.sample(PREFIXES, rnd.randint(0, 2)) if rnd.random() < .4 else []
    root = etree.fromstring(text)
    # lxml drops "#default", so it is left to a unit test.
    canonical = etree.tostring(root, method="c14n", exclusive=True, with_comments=False,
                               inclusive_ns_prefixes=inclusive or None).decode()
    vectors.append({"xml": text, "inclusive": inclusive, "canonical": canonical})
(out / "c14n.json").write_text(json.dumps(vectors, ensure_ascii=False, indent=0))

# ---- responses
def cert(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example")])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2036, 1, 1))
            .sign(key, hashes.SHA256()))
KEYS = {"rsa": rsa.generate_private_key(65537, 2048), "p256": ec.generate_private_key(ec.SECP256R1()),
        "p384": ec.generate_private_key(ec.SECP384R1()), "other": rsa.generate_private_key(65537, 2048)}
CERTS = {k: cert(v) for k, v in KEYS.items()}
SP, ACS, IDP = "https://console.example/saml/1", "https://console.example/auth/sso/acs", "https://idp.example/metadata"
def document(style):
    p, a = ("samlp:", "saml:") if style != "default" else ("samlp:", "")
    ns = 'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"' if style != "default" else ""
    ans = {"default": 'xmlns="urn:oasis:names:tc:SAML:2.0:assertion"', "prefixed": "", "okta":
           'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema"'}[style]
    issuer = f'<saml:Issuer>{IDP}</saml:Issuer>' if style != "default" else f'<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{IDP}</Issuer>'
    xsi = ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string"' if style == "okta" else ""
    def at(n, *vs): return f'<{a}Attribute Name="{n}">' + "".join(f"<{a}AttributeValue{xsi}>{v}</{a}AttributeValue>" for v in vs) + f"</{a}Attribute>"
    return f'''<{p}Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" {ns} ID="_resp1" Version="2.0" IssueInstant="2026-11-24T12:00:00.123Z" Destination="{ACS}" InResponseTo="_req1">{issuer}<{p}Status><{p}StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></{p}Status><{a}Assertion {ans} ID="_as1" Version="2.0" IssueInstant="2026-11-24T12:00:00Z"><{a}Issuer>{IDP}</{a}Issuer><{a}Subject><{a}NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">subject-1</{a}NameID><{a}SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><{a}SubjectConfirmationData InResponseTo="_req1" NotOnOrAfter="2026-11-24T12:05:00Z" Recipient="{ACS}"/></{a}SubjectConfirmation></{a}Subject><{a}Conditions NotBefore="2026-11-24T11:55:00Z" NotOnOrAfter="2026-11-24T13:00:00Z"><{a}AudienceRestriction><{a}Audience>{SP}</{a}Audience></{a}AudienceRestriction></{a}Conditions><{a}AuthnStatement AuthnInstant="2026-11-24T12:00:00Z"><{a}AuthnContext><{a}AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</{a}AuthnContextClassRef></{a}AuthnContext></{a}AuthnStatement><{a}AttributeStatement>{at("email", "Ada@corp.example")}{at("groups", "gw-editors", "A &amp; B")}{at("displayName", "Ada Lövelace")}</{a}AttributeStatement></{a}Assertion></{p}Response>'''
class Signer(XMLSigner):
    """signxml digests with the prefix list but leaves it out of enveloped transforms."""
    def _build_transforms_for_reference(self, *, transforms_node, reference, exclude_c14n_transform_element=True):
        super()._build_transforms_for_reference(transforms_node=transforms_node, reference=reference,
                                                exclude_c14n_transform_element=exclude_c14n_transform_element)
        if reference.inclusive_ns_prefixes:
            etree.SubElement(transforms_node[-1], "{http://www.w3.org/2001/10/xml-exc-c14n#}InclusiveNamespaces",
                             PrefixList=" ".join(reference.inclusive_ns_prefixes))
NS = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
def sign(root, target, key, method, digest="sha256", inclusive=None, c14n=None, mth=methods.enveloped):
    el = root if target == "response" else root.find("saml:Assertion", NS)
    signer = Signer(method=mth, signature_algorithm=method, digest_algorithm=digest,
                       c14n_algorithm=c14n or "http://www.w3.org/2001/10/xml-exc-c14n#")
    signer.namespaces = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
    signed = signer.sign(el, key=KEYS[key].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                         cert=CERTS[key].public_bytes(serialization.Encoding.PEM).decode(), reference_uri="#" + el.get("ID"), inclusive_ns_prefixes=inclusive)
    sig = signed.find("{http://www.w3.org/2000/09/xmldsig#}Signature")
    signed.remove(sig); signed.insert(1, sig)
    if el is root: return signed
    parent = el.getparent(); parent.replace(el, signed); return root
cases = []
def case(name, style, steps, key="rsa", error=None):
    root = etree.fromstring(document(style))
    for s in steps: root = sign(root, **s)
    cases.append({"name": name, "certificate": key, "error": error,
                  "response": base64.b64encode(etree.tostring(root, xml_declaration=True, encoding="UTF-8")).decode()})
R = dict(key="rsa", method="rsa-sha256")
case("entra: signed assertion, default namespace", "default", [dict(target="assertion", **R)])
case("adfs: signed response", "prefixed", [dict(target="response", **R)])
case("keycloak: both signed", "prefixed", [dict(target="assertion", **R), dict(target="response", **R)])
case("okta: both signed, inclusive prefixes", "okta", [dict(target="assertion", inclusive=["xs"], **R), dict(target="response", inclusive=["xs"], **R)])
case("rsa-sha512", "prefixed", [dict(target="assertion", key="rsa", method="rsa-sha512", digest="sha512")])
case("rsa-sha384", "okta", [dict(target="response", key="rsa", method="rsa-sha384", digest="sha384")])
case("ecdsa-sha256", "default", [dict(target="assertion", key="p256", method="ecdsa-sha256")], key="p256")
case("ecdsa-sha384", "prefixed", [dict(target="response", key="p384", method="ecdsa-sha384", digest="sha384")], key="p384")
case("another key", "prefixed", [dict(target="assertion", **R)], key="other", error="Signature")
case("inclusive c14n", "prefixed", [dict(target="assertion", c14n="http://www.w3.org/TR/2001/REC-xml-c14n-20010315", **R)], error="Algorithm")
case("unsigned", "prefixed", [], error="Unsigned")
(out / "responses.json").write_text(json.dumps({
    "certificates": {k: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for k, c in CERTS.items()},
    "cases": cases}, indent=1))
print(len(vectors), len(cases))
