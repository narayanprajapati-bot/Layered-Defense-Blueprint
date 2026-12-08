set -e
cd /home/claude/work
conv(){ node assemble.js >/dev/null; zip -d Layered_Defense_Blueprint.docx '*/' >/dev/null 2>&1 || true; python /mnt/skills/public/docx/scripts/office/soffice.py --headless --convert-to pdf Layered_Defense_Blueprint.docx >/dev/null 2>&1; }
rm -f toc.json; conv; python3 toc.py Layered_Defense_Blueprint.pdf
cp toc.json t1.json; conv; python3 toc.py Layered_Defense_Blueprint.pdf; diff toc.json t1.json && echo STABLE
