# Offline common-password blocklist

`django-common-passwords.txt.gz` is copied unchanged from Django 5.2.7:
https://github.com/django/django/blob/5.2.7/django/contrib/auth/common-passwords.txt.gz

It contains 19,640 entries (Django's approximately 20,000 common-password list).
Django is not installed or
used as a framework here. The original BSD license is in `DJANGO-LICENSE.txt`.

SHA-256 of the unchanged gzip file:
`3c1baed62596de36860824eb3f436d5932d37ca8b06e59df78f5a44ec175afe4`.

Password checks happen locally; no entered password is sent to an external API.
This fixed list is not a comprehensive or live breach-checking service. Refresh
the list deliberately and increment `POLICY_VERSION` in `services/passwords.py`
when changing the policy; existing sessions will then require reassessment.
