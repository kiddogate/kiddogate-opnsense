{% if helpers.exists('OPNsense.KiddoGate.general.enabled') and OPNsense.KiddoGate.general.enabled == '1' %}
kiddogate_enable="YES"
{% else %}
kiddogate_enable="NO"
{% endif %}
