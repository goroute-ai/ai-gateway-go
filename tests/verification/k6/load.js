import { sleep } from 'k6';
import { checkChat, chatBody, post } from './common.js';

export const options = {
  scenarios: {
    steady: {
      executor: 'ramping-vus',
      startVUs: 5,
      stages: [
        { duration: '30s', target: 50 },
        { duration: '1m', target: 100 },
        { duration: '1m', target: 100 },
        { duration: '30s', target: 0 },
      ],
      gracefulRampDown: '20s',
    },
  },
  thresholds: {
    checks: ['rate>0.995'],
    http_req_failed: ['rate<0.005'],
    http_req_duration: ['p(95)<1500', 'p(99)<3000'],
  },
};

export default function () {
  checkChat(post(chatBody(`verification load ${__VU}-${__ITER}`)), 'load');
  sleep(0.1);
}
