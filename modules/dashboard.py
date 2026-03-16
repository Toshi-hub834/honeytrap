"""
HoneyTrap Dashboard — Real-time Flask web interface
"""

import json
import time
import os
import threading
from datetime import datetime
from flask import Flask, render_template, jsonify, Response, stream_with_context
from modules.report import generate_html_report


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(os.path.dirname(BASE_DIR), 'templates')
STATIC_DIR = os.path.join(os.path.dirname(BASE_DIR), 'static')

def run_dashboard(logger, port=5000):
    app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR)
    app.config['SECRET_KEY'] = 'honeytrap-secret'

    @app.route('/')
    def index():
        return render_template('dashboard.html')

    @app.route('/api/stats')
    def api_stats():
        return jsonify(logger.get_stats())

    @app.route('/api/events')
    def api_events():
        return jsonify(logger.get_recent(100))

    @app.route('/api/top_ips')
    def api_top_ips():
        data = [{'ip': ip, 'count': count} for ip, count in logger.get_top_ips(10)]
        return jsonify(data)

    @app.route('/api/timeline')
    def api_timeline():
        return jsonify(logger.get_timeline())

    @app.route('/api/countries')
    def api_countries():
        return jsonify(logger.get_countries())

    @app.route('/api/creds')
    def api_creds():
        return jsonify(logger.get_creds(20))

    @app.route('/api/summary')
    def api_summary():
        stats    = logger.get_stats()
        top_ips  = logger.get_top_ips(5)
        countries = logger.get_countries()
        recent   = logger.get_recent(10)

        threat_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for e in logger.events:
            lvl = e.get('threat', {}).get('level', 'LOW')
            threat_counts[lvl] = threat_counts.get(lvl, 0) + 1

        return jsonify({
            'stats':         stats,
            'top_ips':       [{'ip': ip, 'count': c} for ip, c in top_ips],
            'countries':     countries,
            'threat_counts': threat_counts,
            'recent_events': recent,
        })

    @app.route('/stream')
    def stream():
        """Server-Sent Events — push new attacks to dashboard in real time"""
        def event_stream():
            last_count = len(logger.events)
            while True:
                time.sleep(1)
                current = logger.events
                if len(current) > last_count:
                    new_events = current[last_count:]
                    for event in new_events:
                        yield f"data: {json.dumps(event)}\n\n"
                    last_count = len(current)

        return Response(
            stream_with_context(event_stream()),
            mimetype='text/event-stream',
            headers={
                'Cache-Control':   'no-cache',
                'X-Accel-Buffering': 'no',
            }
        )

    @app.route('/report')
    def report():
        html = generate_html_report(logger)
        return Response(html, mimetype='text/html')

    @app.route('/report/download')
    def report_download():
        html = generate_html_report(logger)
        return Response(
            html,
            mimetype='text/html',
            headers={'Content-Disposition': f'attachment; filename=honeytrap_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.html'}
        )

    import logging as pylog
    pylog.getLogger('werkzeug').setLevel(pylog.ERROR)
    app.run(host='0.0.0.0', port=port, debug=False, threaded=True)
