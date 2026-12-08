/*
 * OPNsense Lobby Dashboard Widget for os-kiddogate (OPNsense 24.7 / 25.x BaseTableWidget)
 */

export default class KiddoGate extends BaseTableWidget {
    constructor() {
        super();
        this.tickTimeout = 15;
    }

    getGridOptions() {
        return {
            sizeToContent: 320
        };
    }

    getMarkup() {
        let $container = $('<div></div>');
        let $table = this.createTable('kiddogate-widget-table', {
            headerPosition: 'top',
            headers: [
                this.translations.title || 'Profile',
                'Status / Screen Time',
                'Quick Controls'
            ]
        });
        $container.append($table);
        return $container;
    }

    async onWidgetTick() {
        const data = await this.ajaxCall('/api/kiddogate/service/liveStatus');
        if (!data || !data.profiles || data.profiles.length === 0) {
            this.updateTable('kiddogate-widget-table', [
                [this.translations.noprofiles || 'No child profiles configured', '', '<a href="/ui/kiddogate/profiles">Configure</a>']
            ]);
            return;
        }

        let rows = [];
        for (const prof of data.profiles) {
            let stateBadge = `<span class="label label-success">${this.translations.online || 'Online'}</span>`;
            if (prof.effective_state === 'paused') {
                stateBadge = `<span class="label label-danger">${this.translations.paused || 'Paused'}</span>`;
            } else if (prof.effective_state === 'homework') {
                stateBadge = `<span class="label label-info">${this.translations.homework || 'Homework'}</span>`;
            } else if (prof.effective_state === 'bedtime') {
                stateBadge = `<span class="label label-warning">${this.translations.bedtime || 'Scheduled'}</span>`;
            } else if (prof.effective_state === 'quota_exceeded') {
                stateBadge = `<span class="label label-danger">${this.translations.quota || 'Quota Reached'}</span>`;
            }

            let quotaInfo = prof.daily_quota_minutes > 0
                ? `<small class="text-muted">${prof.used_minutes}/${prof.daily_quota_minutes}m</small>`
                : `<small class="text-muted">${prof.used_minutes || 0}m</small>`;

            let pauseBtn = (prof.paused === '1' || prof.effective_state === 'paused')
                ? `<button class="btn btn-xs btn-success pc-w-pause" data-uuid="${prof.uuid}" data-paused="0"><i class="fa fa-play"></i></button>`
                : `<button class="btn btn-xs btn-danger pc-w-pause" data-uuid="${prof.uuid}" data-paused="1"><i class="fa fa-pause"></i></button>`;

            let hwBtn = (prof.homework_mode === '1' || prof.effective_state === 'homework')
                ? `<button class="btn btn-xs btn-info pc-w-hw" data-uuid="${prof.uuid}" data-hw="0"><i class="fa fa-book"></i> Off</button>`
                : `<button class="btn btn-xs btn-default pc-w-hw" data-uuid="${prof.uuid}" data-hw="1"><i class="fa fa-book"></i> 1h</button>`;

            rows.push([
                `<strong><a href="/ui/kiddogate/index">${$('<div>').text(prof.name).html()}</a></strong>`,
                `${stateBadge} ${quotaInfo}`,
                `${pauseBtn} ${hwBtn}`
            ]);
        }

        this.updateTable('kiddogate-widget-table', rows);

        $('.pc-w-pause').off('click').on('click', async (e) => {
            e.preventDefault();
            const uuid = $(e.currentTarget).data('uuid');
            const paused = $(e.currentTarget).data('paused');
            await this.ajaxCall(`/api/kiddogate/settings/pauseProfile/${uuid}`, { paused: paused, duration_minutes: 0 }, 'POST');
            await this.onWidgetTick();
        });

        $('.pc-w-hw').off('click').on('click', async (e) => {
            e.preventDefault();
            const uuid = $(e.currentTarget).data('uuid');
            const hw = $(e.currentTarget).data('hw');
            await this.ajaxCall(`/api/kiddogate/settings/homeworkProfile/${uuid}`, { homework_mode: hw, duration_minutes: hw ? 60 : 0 }, 'POST');
            await this.onWidgetTick();
        });
    }
}
