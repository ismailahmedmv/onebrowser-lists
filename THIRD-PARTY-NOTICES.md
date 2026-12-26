# Third-party notices

The files in `v1/` (on the branch `published`) are made from other people's
lists. This page gives their credit and licences. It covers those lists only.
The tools that make them, on the main branch, are under the MIT License.

## EasyList and EasyPrivacy

`v1/ios/rules-*.json`, `v1/ios/blocklist-domains.txt`,
`v1/ios/popup-domains.txt`, `v1/android/filters.txt` and
`v1/android/cosmetic.txt` are adapted from EasyList and EasyPrivacy.

- Copyright (c) The EasyList authors: https://easylist.to/
- Source: https://github.com/easylist/easylist
- The authors offer the lists under the GNU General Public License version 3
  or the Creative Commons Attribution-ShareAlike 3.0 Unported licence, or any
  later version of either (https://easylist.to/pages/licence.html). One Browser
  uses them under
  **Creative Commons Attribution-ShareAlike 3.0 Unported**:
  https://creativecommons.org/licenses/by-sa/3.0/
  (full text: https://creativecommons.org/licenses/by-sa/3.0/legalcode)
- What was changed: `tools/build_blocklists.py` converts the rules to the
  formats that WebKit and the Android and Windows apps read, joins the two
  lists with a short list of our own (`tools/blocklists/`), and leaves out
  rules those formats can't express.
- The adapted files are shared under the same licence, Creative Commons
  Attribution-ShareAlike 3.0 Unported. The EasyList authors don't endorse One
  Browser.

## Phishing.Database

`v1/common/phishing.bin` is made from the active domains in Phishing.Database
(https://github.com/Phishing-Database/Phishing.Database). It holds the first 8
bytes of the SHA-256 of each name. Hosts that many people share are left out.

MIT License

Copyright (c) 2018-2026 Mitchell Krog - github.com/mitchellkrogza
Copyright (c) 2018-2026 Nissar Chababy - github.com/funilrys
Copyright (c) 2018-2026 Phishing.Database Contributors - github.com/Phishing-Database

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
