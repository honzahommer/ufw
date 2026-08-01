'''table.py: ipset-based table management for ufw'''
#
# Copyright 2008-2023 Canonical Ltd.
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU General Public License version 3,
#    as published by the Free Software Foundation.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

import os
import re

from ufw.common import UFWError
from ufw.util import cmd, debug


TABLES_SUBDIR = 'tables.d'
TABLE_EXT = '.table'

# ipset names: start with letter, then alphanumeric/underscore/hyphen, max 31 chars
_VALID_NAME_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9_-]{0,30}$')

# Subcommand keywords that may not be used as table names
_RESERVED = frozenset(['create', 'create-or-flush'])


def _tables_dir(datadir=None):
    import ufw.common
    from ufw.util import _findpath
    config_dir = _findpath(ufw.common.config_dir, datadir)
    return os.path.join(config_dir, 'ufw', TABLES_SUBDIR)


def valid_table_name(name):
    '''Return True if name is acceptable as an ipset name'''
    if name in _RESERVED:
        return False
    return bool(_VALID_NAME_RE.match(name))


class UFWTableManager:
    '''Manage ipset tables on behalf of ufw.

    Each table is persisted as /etc/ufw/tables.d/<name>.table in ipset-restore
    format so that ufw-init-functions can restore them on firewall start.
    '''

    def __init__(self, dryrun=False, datadir=None):
        self.dryrun = dryrun
        self.tables_dir = _tables_dir(datadir)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _table_file(self, name):
        return os.path.join(self.tables_dir, name + TABLE_EXT)

    def _ensure_dir(self):
        if not self.dryrun and not os.path.isdir(self.tables_dir):
            os.makedirs(self.tables_dir, 0o755)

    def _ipset(self, args, fail_ok=False):
        if self.dryrun:
            debug('> ipset ' + ' '.join(str(a) for a in args))
            return (0, '')
        (rc, out) = cmd(['ipset'] + list(args))
        if rc != 0 and not fail_ok:
            raise UFWError(_("ipset error: %s") % out.strip())
        return (rc, out)

    def _table_exists_on_disk(self, name):
        return os.path.isfile(self._table_file(name))

    def _require_table(self, name):
        if not valid_table_name(name):
            raise UFWError(_("Invalid table name '%s'") % name)
        if not self._table_exists_on_disk(name):
            raise UFWError(_("Table '%s' does not exist") % name)

    def _read_file(self, name):
        '''Return (set_type, [entries]) parsed from the saved .table file.'''
        set_type = 'hash:ip'
        entries = []
        fpath = self._table_file(name)
        try:
            with open(fpath) as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    parts = line.split()
                    if parts[0] == 'create' and len(parts) >= 3:
                        set_type = parts[2]
                    elif parts[0] == 'add' and len(parts) >= 3:
                        entries.append(parts[2])
        except IOError as exc:
            raise UFWError(_("Could not read '%s': %s") % (fpath, exc))
        return (set_type, entries)

    def _write_file(self, name, set_type, entries):
        if self.dryrun:
            debug('> write table file for %s (%s, %d entries)' %
                  (name, set_type, len(entries)))
            return
        self._ensure_dir()
        fpath = self._table_file(name)
        with open(fpath, 'w') as f:
            f.write('create %s %s\n' % (name, set_type))
            for e in entries:
                f.write('add %s %s\n' % (name, e))

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create(self, name, set_type='hash:ip'):
        '''Create a new ipset and save its definition.'''
        if not valid_table_name(name):
            raise UFWError(_("Invalid table name '%s'") % name)
        if self._table_exists_on_disk(name):
            raise UFWError(_("Table '%s' already exists") % name)
        self._ipset(['create', name, set_type])
        self._write_file(name, set_type, [])
        return _("Table '%s' created") % name

    def create_or_flush(self, name, set_type='hash:ip'):
        '''Create the table, or flush it if it already exists.'''
        if not valid_table_name(name):
            raise UFWError(_("Invalid table name '%s'") % name)
        if self._table_exists_on_disk(name):
            return self.flush(name)
        return self.create(name, set_type)

    def add_entry(self, name, addr):
        '''Add an IP address to an existing table.'''
        self._require_table(name)
        self._ipset(['add', name, addr])
        (set_type, entries) = self._read_file(name)
        if addr not in entries:
            entries.append(addr)
        self._write_file(name, set_type, entries)
        return _("Added '%s' to table '%s'") % (addr, name)

    def del_entry(self, name, addr):
        '''Remove an IP address from a table.'''
        self._require_table(name)
        self._ipset(['del', name, addr])
        (set_type, entries) = self._read_file(name)
        entries = [e for e in entries if e != addr]
        self._write_file(name, set_type, entries)
        return _("Removed '%s' from table '%s'") % (addr, name)

    def flush(self, name):
        '''Remove all entries from a table (keep the set itself).'''
        self._require_table(name)
        self._ipset(['flush', name])
        (set_type, _) = self._read_file(name)
        self._write_file(name, set_type, [])
        return _("Table '%s' flushed") % name

    def destroy(self, name):
        '''Destroy a table and delete its saved definition.'''
        self._require_table(name)
        self._ipset(['destroy', name])
        if not self.dryrun:
            fpath = self._table_file(name)
            if os.path.isfile(fpath):
                os.remove(fpath)
        return _("Table '%s' destroyed") % name

    def list(self, name):
        '''Return the live ipset listing for a table.'''
        self._require_table(name)
        (_, out) = self._ipset(['list', name])
        return out

    def list_all(self):
        '''Return a sorted list of all saved table names.'''
        if not os.path.isdir(self.tables_dir):
            return []
        names = []
        for fname in sorted(os.listdir(self.tables_dir)):
            if fname.endswith(TABLE_EXT):
                names.append(fname[:-len(TABLE_EXT)])
        return names
