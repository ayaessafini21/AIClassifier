from django import forms 

class DbConnectionForm(forms.Form):
    db_type = forms.ChoiceField(choices=[
        ("PostgreSQL", "PostgreSQL"),
        ("MySQL", "MySQL"),
    ])
    host = forms.CharField(max_length=100)
    port = forms.IntegerField()
    db_name = forms.CharField(max_length=100)
    table_name = forms.CharField(max_length=100)
    username = forms.CharField(max_length=100)
    password = forms.CharField(widget=forms.PasswordInput)