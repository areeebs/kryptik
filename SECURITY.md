# Security

KRYPTIK is a static site. It has no server, no database and no accounts. Everything runs in the visitor's browser and reads public sources.

## Report a problem

Please use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Please do not open a public issue for a security bug. I will reply as soon as I can.

## What is in scope

- Cross site scripting or content injection through feed, API or URL data.
- Anything that leaks a visitor's data or lets one site act as another.
- Mistakes in the build workflows that could expose a secret or let someone publish changes.

## Things you will not find

There are no passwords stored by KRYPTIK. Google handles sign in. The only secrets the project uses are an optional newsletter key and a free Ransomware.live API key, a free NVD API key, both kept in GitHub Actions secrets. Neither is ever sent to a visitor's browser.
