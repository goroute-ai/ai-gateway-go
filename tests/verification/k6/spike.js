import { sleep } from 'k6';
import { checkChat, chatBody, post } from './common.js';

export const options = {
  scenarios: {
    spike: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '20s', target: 200 },
        { duration: '30s', target: 200 },
        { duration: '20s', target: 0 },
      ],
      gracefulRampDown: '30s',
    },
  },
  thresholds: {
    checks: ['rate>0.98'],
    http_req_failed: ['rate<0.02'],
    http_req_duration: ['p(95)<4000'],
  },
};

export default function () {
  checkChat(post(chatBody(`verification spike ${__VU}-${__ITER}`)), 'spike');
  sleep(0.05);
}
