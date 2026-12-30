from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("executions", "0003_toolinvocation_admitted_at"),
    ]

    operations = [
        migrations.AddField(
            model_name="toolinvocation",
            name="egress_audit",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
