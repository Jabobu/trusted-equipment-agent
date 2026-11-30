"""Owner intake control updates the same durable flag read by the manager."""
import json
import tempfile
from pathlib import Path

from .api import main
from .store import connect_db, initialize_db


def test_intake_commands_share_database_state(capsys):
    with tempfile.TemporaryDirectory() as directory:
        db = Path(directory) / 'provider.sqlite'
        conn = connect_db(db)
        initialize_db(conn)
        conn.close()
        config = Path(directory) / 'config.json'
        config.write_text(json.dumps({'db_path': str(db)}))
        assert main(['intake', 'status', '--config', str(config)]) == 0
        assert capsys.readouterr().out.strip() == 'paused'
        assert main(['intake', 'resume', '--db-path', str(db)]) == 0
        conn = connect_db(db)
        assert conn.execute('SELECT intake_paused FROM schema_meta').fetchone() == (0,)
        conn.close()
        assert main(['intake', 'pause', '--config', str(config)]) == 0
        conn = connect_db(db)
        assert conn.execute('SELECT intake_paused FROM schema_meta').fetchone() == (1,)
        conn.close()
