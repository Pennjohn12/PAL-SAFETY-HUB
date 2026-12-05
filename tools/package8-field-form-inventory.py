"""Local UI inventory; explicit mechanical catalog refresh, never a browser test."""
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys

FORMS = ('harness-checklist', 'scissor-lift-inspection', 'scaffold-checklist', 'incident-report',
         'decon-setup-checklist', 'ppe-inspection-checklist', 'respirator-checklist',
         'demolition-safety-checklist')


def require(ok):
    if not ok:
        raise ValueError('FIELD_FORM_INVENTORY_INVALID')


class Inventory(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sections = []
        self.current = None
        self.forms = {}
        self.select = None
        self.option = None

    def handle_starttag(self, tag, attrs):
        # HTMLParser preserves duplicate attributes: do not silently choose one.
        require(len(attrs) == len({key for key, _ in attrs}))
        attrs = dict(attrs)
        if tag == 'section':
            key = attrs.get('id')
            self.sections.append(key)
            if key in FORMS:
                require(self.current is None and key not in self.forms)
                self.current = key
                self.forms[key] = []
        if self.current is None or tag not in ('input', 'textarea', 'select', 'option'):
            return
        if tag == 'option':
            if self.select is not None:
                require(self.option is None)
                self.option = {'value': attrs.get('value'), 'text': '', 'disabled': 'disabled' in attrs}
            return
        if 'name' not in attrs or 'disabled' in attrs:
            return
        name = attrs['name']
        kind = attrs.get('type', 'text') if tag == 'input' else tag
        require(isinstance(name, str) and 0 < len(name) <= 128 and name.isascii()
                and kind in ('text', 'date', 'number', 'time', 'email', 'tel', 'radio', 'checkbox', 'select', 'textarea'))
        row = {'name': name, 'kind': kind, 'required': 'required' in attrs,
               'readOnly': 'readonly' in attrs, 'multiple': 'multiple' in attrs,
               'min': attrs.get('min'), 'max': attrs.get('max'), 'maxLength': attrs.get('maxlength')}
        if kind in ('radio', 'checkbox'):
            row['value'] = attrs.get('value', 'on')
        if kind == 'select':
            require(self.select is None)
            row['options'] = []
            self.select = row
        self.forms[self.current].append(row)

    def handle_data(self, data):
        if self.option is not None:
            self.option['text'] += data

    def handle_endtag(self, tag):
        if tag == 'option' and self.option is not None:
            value = self.option['value']
            # DOM option fallback collapses ASCII whitespace in text content.
            if value is None:
                value = re.sub(r'[ \t\r\n\f]+', ' ', self.option['text']).strip(' \t\r\n\f')
            self.select['options'].append({'value': value, 'disabled': self.option['disabled']})
            self.option = None
        if tag == 'select' and self.select is not None:
            require(self.option is None)
            self.select = None
        if tag == 'section':
            require(bool(self.sections))
            key = self.sections.pop()
            if key == self.current:
                require(self.select is None and self.option is None)
                self.current = None


def inventory(source):
    require(isinstance(source, str) and len(source.encode('utf8')) <= 4 * 1024 * 1024)
    parser = Inventory()
    parser.feed(source)
    parser.close()
    require(not parser.sections and parser.current is None and parser.select is None
            and set(parser.forms) == set(FORMS))
    forms = {}
    for key in FORMS:
        controls = parser.forms[key]
        require(controls and len(controls) <= 1024)
        fields = {}
        for control in controls:
            group = fields.setdefault(control['name'], [])
            group.append(control)
        for rows in fields.values():
            if len(rows) > 1:
                require(rows[0]['kind'] in ('radio', 'checkbox')
                        and all(row['kind'] == rows[0]['kind'] for row in rows)
                        and len({row['value'] for row in rows}) == len(rows))
        canonical = json.dumps(controls, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        forms[key] = {'controls': len(controls), 'uniqueFields': len(fields),
                      'controlSha256': hashlib.sha256(canonical).hexdigest(), 'fields': fields}
    return {'schema': 'local-field-control-inventory-v1',
            'sourceSha256': hashlib.sha256(source.encode('utf8')).hexdigest(), 'forms': forms,
            'runtimeDomVerified': False, 'payloadSchemaApproved': False,
            'authorityFieldsTrusted': False}


def payload_catalog(record):
    """Compile content-shape hints only; not required safety-completeness policy."""
    forms = {}
    for form, values in record['forms'].items():
        fields = {}
        for name, controls in values['fields'].items():
            first = controls[0]
            kind = first['kind']
            require(all(control['kind'] == kind for control in controls))
            options = None
            if kind in ('radio', 'checkbox'):
                options = [control['value'] or True for control in controls]
            elif kind == 'select':
                require(len(controls) == 1 and not first['multiple'])
                options = [row['value'] for row in first['options']]
            fields[name] = {'kind': kind, 'values': options, 'multiple': kind == 'checkbox' and len(controls) > 1,
                            'required': any(control['required'] for control in controls),
                            'min': first['min'], 'max': first['max'], 'maxLength': first['maxLength']}
        forms[form] = fields
    return {'schemaVersion': 'field-content-shape-v1', 'sourceSha256': record['sourceSha256'], 'forms': forms}


if __name__ == '__main__':
    # Fixed local source only; optional fixed generated outputs, no app imports/network.
    try:
        source = (Path(__file__).resolve().parents[1] / 'index.html').read_bytes().decode('utf8')
        record = inventory(source)
        if sys.argv[1:] == ['--refresh-catalog']:
            # Mechanical regeneration only. Preserve the historical PAL_CONTROL
            # inventory evidence; current source inventory travels with catalog.
            root = Path(__file__).resolve().parents[1]
            for name, value in [('linked-field-form-inventory.json', record),
                                ('linked-field-form-catalog.json', payload_catalog(record))]:
                (root / 'functions' / name).write_bytes(
                    (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('utf8'))
            print('FIELD_FORM_CATALOG_REFRESH_PASS')
        else:
            require(not sys.argv[1:])
            print(json.dumps(record, sort_keys=True, separators=(',', ':')))
    except Exception:
        print('FIELD_FORM_INVENTORY_STOP')
        raise SystemExit(1)
