"""Generate small synthetic files in the MSRC CVRF shape, for offline testing only."""
import json, random, pathlib
random.seed(1)
out = pathlib.Path(__file__).parent / "sample"
months = [("2021-Jan","2021-01-12"),("2021-Feb","2021-02-09"),("2022-Mar","2022-03-08"),("2023-Jun","2023-06-13"),("2024-Oct","2024-10-08")]
comps = ["Windows Kernel","Microsoft Exchange Server","Microsoft Excel","SharePoint Server","Hyper-V"]
imps = ["Elevation of Privilege","Remote Code Execution","Information Disclosure","Denial of Service","Spoofing"]
upd = []
n = 0
for mid, date in months:
    vulns = []
    for i in range(random.randint(8, 15)):
        n += 1
        c, im = random.choice(comps), random.choice(imps)
        expl = random.random() < .12
        ei = "Exploitation Detected" if expl else random.choice(["Exploitation More Likely","Exploitation Less Likely"])
        vulns.append({"CVE": f"CVE-{mid[:4]}-{10000+n}", "Title": {"Value": f"{c} {im} Vulnerability"},
          "Threats": [{"Type":0,"Description":{"Value":im},"ProductID":["1","2"]},
                      {"Type":3,"Description":{"Value":random.choice(["Critical","Important","Important"])},"ProductID":["1"]},
                      {"Type":1,"Description":{"Value":f"Publicly Disclosed:No;Exploited:{'Yes' if expl else 'No'};Latest Software Release:{ei};Older Software Release:{ei}"},"ProductID":["1"]}],
          "CVSSScoreSets":[{"BaseScore":round(random.uniform(4,9.8),1)}],
          "CWE":[{"ID":random.choice(["CWE-416","CWE-787","CWE-20"])}],
          "Remediations":[{"Type":2,"Description":{"Value":str(5000000+n)},"ProductID":["1"]}]})
    vulns.append({"CVE": f"CVE-{mid[:4]}-9{n}", "Title":{"Value":"Chromium: CVE-x Use after free in Foo"},
      "Threats":[{"Type":3,"Description":{"Value":"Important"},"ProductID":["3"]}]})
    doc = {"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 10"},{"ProductID":"2","Value":"Windows 11"},{"ProductID":"3","Value":"Microsoft Edge (Chromium-based)"}]},"Vulnerability":vulns}
    (out / f"{mid}.json").write_text(json.dumps(doc))
    upd.append({"ID": mid, "InitialReleaseDate": date+"T08:00:00Z", "CvrfUrl": f"https://example.invalid/{mid}"})
(out / "updates.json").write_text(json.dumps({"value": upd}))
