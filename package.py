"""Fill in the manifest made by `mkp template security_txt` (run as the site user)."""
import ast, pathlib, pprint, sys

path = pathlib.Path(sys.argv[1])
manifest = ast.literal_eval(path.read_text())
manifest.update(
    title="security.txt check (RFC 9116)",
    author="kokybiskasvetaine.lt <info@kokybiskasvetaine.lt>",
    description=pathlib.Path(sys.argv[2]).read_text().strip(),
    download_url="https://kokybiskasvetaine.lt/checkmk-security-txt/",
    version="1.0.0",
    **{"version.min_required": "2.4.0", "version.usable_until": None},
)
path.write_text(pprint.pformat(manifest) + "\n")
print(path.read_text())
