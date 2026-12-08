// app.js - WeFix Garage frontend logic (Vue 3)
const { createApp } = Vue;

createApp({
  data() {
    return {
      token: localStorage.getItem('token'), // kept so a page refresh stays logged in
      user: null,
      message: '',
      tab: 'services',
      loginForm: { username: '', password: '' },
      reg: {},
      // One form object per section, used for both adding and editing
      forms: { customers: {}, vehicles: {}, services: {}, parts: {}, employees: {} },
      // Data loaded from the server
      customers: [], vehicles: [], services: [], parts: [], orders: [], employees: [],
      dashboard: { statuses: [], lowStock: [] },
      // The service currently opened by a technician
      selected: null,
      serviceParts: [],
      partLine: { quantity: 1, stage: 'required' },
      invoice: null,
      // Reports
      weekFrom: '', month: '', weekly: null, guarantee: null,
      // Fixed lists (must match server.js)
      statuses: ['Booked', 'Inspection', 'In Progress', 'On Hold',
        'Ready for Collection', 'Collected'],
      roles: ['admin', 'clerk', 'technician', 'inventory'],
      accessLevels: {
        report: 'Report only (view)',
        update: 'Update only',
        report_update: 'Report and update',
        full: 'Complete system access'
      },
      roleAreas: {
        admin: ['customers', 'services', 'work', 'parts'],
        clerk: ['customers', 'services'],
        technician: ['work'],
        inventory: ['parts']
      }
    };
  },

  computed: {
    isStaff() { return !!this.user && this.user.type === 'employee'; },
    canReport() {
      return this.isStaff && ['report', 'report_update', 'full'].includes(this.user.access);
    },
    // Menu buttons depend on who is logged in
    tabs() {
      if (!this.isStaff) {
        return [['services', 'My services'], ['vehicles', 'My vehicles'],
          ['customers', 'My details']];
      }
      const list = [['services', 'Services'], ['customers', 'Customers'],
        ['vehicles', 'Vehicles'], ['parts', 'Parts and stock']];
      if (this.canReport) list.push(['reports', 'Reports']);
      if (this.user.access === 'full') list.push(['employees', 'Employees']);
      return list;
    },
    onHold() { return this.services.filter(s => s.status === 'On Hold'); },
    ready() { return this.services.filter(s => s.status === 'Ready for Collection'); },
    current() { return this.services.filter(s => s.status !== 'Collected'); },
    originals() { return this.parts.filter(p => !p.substitute_for); }
  },

  methods: {
    // Format a number as money
    money(n) { return '£' + Number(n || 0).toFixed(2); },

    // True if the logged in employee may change records in this area.
    // This only hides forms and buttons; the server checks again.
    can(area) {
      const u = this.user;
      if (!this.isStaff) return false;
      if (u.access === 'full') return true;
      if (!['update', 'report_update'].includes(u.access)) return false;
      return (this.roleAreas[u.role] || []).includes(area);
    },

    // Send a request to the server. Returns null if anything goes wrong.
    async api(method, url, body) {
      try {
        const res = await fetch('/api' + url, {
          method,
          headers: { 'Content-Type': 'application/json', Authorization: this.token || '' },
          body: body ? JSON.stringify(body) : undefined
        });
        const data = await res.json();
        if (!res.ok) {
          this.message = data.error || 'Something went wrong';
          return null;
        }
        return data;
      } catch (e) {
        this.message = 'Could not reach the server';
        return null;
      }
    },

    // Send a change to the server, show its message, then reload everything
    async save(method, url, body) {
      this.message = '';
      const data = await this.api(method, url, body);
      if (data) {
        this.message = data.message || 'Saved';
        await this.loadAll();
      }
      return data;
    },

    // Load all the lists the logged in user is allowed to see
    async loadAll() {
      this.services = (await this.api('GET', '/services')) || [];
      this.vehicles = (await this.api('GET', '/vehicles')) || [];
      this.customers = (await this.api('GET', '/customers')) || [];
      if (this.isStaff) {
        this.dashboard = (await this.api('GET', '/dashboard')) || { statuses: [], lowStock: [] };
        this.parts = (await this.api('GET', '/parts')) || [];
        this.orders = (await this.api('GET', '/orders')) || [];
      }
      if (this.isStaff && this.user.access === 'full') {
        this.employees = (await this.api('GET', '/employees')) || [];
      }
      // Refresh the opened service, if there is one
      if (this.selected) {
        const s = this.services.find(x => x.id === this.selected.id);
        if (s) await this.openService(s); else this.selected = null;
      }
    },

    // ----- Login, logout, registration -----
    async doLogin() {
      this.message = '';
      const data = await this.api('POST', '/login', this.loginForm);
      if (!data) return;
      this.token = data.token;
      this.user = data.user;
      localStorage.setItem('token', data.token);
      this.loginForm = { username: '', password: '' };
      this.tab = 'services';
      await this.loadAll();
    },

    async logout() {
      await this.api('POST', '/logout');
      localStorage.removeItem('token');
      this.token = null;
      this.user = null;
      this.selected = null;
      this.invoice = null;
      this.message = '';
    },

    async register() {
      this.message = '';
      const data = await this.api('POST', '/register', this.reg);
      if (data) {
        this.message = data.message;
        this.reg = {};
      }
    },

    // ----- Generic add / edit / delete used by every section -----
    async saveForm(name) {
      const form = this.forms[name];
      const data = form.id
        ? await this.save('PUT', '/' + name + '/' + form.id, form)
        : await this.save('POST', '/' + name, form);
      if (data) this.forms[name] = {};
    },

    edit(name, row) {
      this.forms[name] = { ...row }; // copy the row into the form
    },

    async remove(name, id) {
      if (confirm('Are you sure you want to delete this?')) {
        await this.save('DELETE', '/' + name + '/' + id);
      }
    },

    // ----- Service work (technicians) -----
    async openService(s) {
      this.selected = { ...s };
      this.serviceParts = (await this.api('GET', '/services/' + s.id + '/parts')) || [];
    },

    async saveProgress() {
      await this.save('PUT', '/services/' + this.selected.id + '/progress', this.selected);
    },

    async addPart() {
      const data = await this.save('POST', '/services/' + this.selected.id + '/parts',
        this.partLine);
      if (data) this.partLine = { quantity: 1, stage: this.partLine.stage };
    },

    // ----- Invoices -----
    async showInvoice(id) {
      this.message = '';
      this.invoice = await this.api('GET', '/services/' + id + '/invoice');
    },

    async pay() {
      const id = this.invoice.service.id;
      await this.save('PUT', '/services/' + id + '/pay');
      await this.showInvoice(id);
    },

    printPage() { window.print(); },

    // ----- Stock re-ordering -----
    async orderPart(p) {
      const quantity = prompt('Quantity of ' + p.part_number + ' to order:', '5');
      if (quantity) await this.save('POST', '/orders', { part_id: p.id, quantity });
    },

    // ----- Reports -----
    async runWeekly() {
      this.message = '';
      this.weekly = await this.api('GET', '/reports/weekly?from=' + this.weekFrom);
    },

    async runGuarantee() {
      this.message = '';
      this.guarantee = await this.api('GET', '/reports/guarantee?month=' + this.month);
    }
  },

  // When the page opens, stay logged in if the saved token is still valid
  async mounted() {
    if (!this.token) return;
    const user = await this.api('GET', '/me');
    if (user) {
      this.user = user;
      await this.loadAll();
    } else {
      localStorage.removeItem('token');
      this.token = null;
      this.message = '';
    }
  }
}).mount('#app');