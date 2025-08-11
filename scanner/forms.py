from django import forms

class ScanForm(forms.Form):
    base_url = forms.URLField(label="Target URL (localhost only)")
    crawl = forms.BooleanField(required=False, initial=True, label="Crawl site")
    max_pages = forms.IntegerField(initial=10, min_value=1, max_value=50, label="Max pages to crawl")
    confirm = forms.BooleanField(label="I confirm I own or have permission to test this target")
