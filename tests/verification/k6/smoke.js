import { sleep } from 'k6';
import { checkChat, chatBody, post } from './common.js';

export const options = {
  vus: 1,
  iterations: 10,
  thresholds: {
    checks: ['rate>0.99'],
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<3000'],
  },
};

export default function () {
  checkChat(post(chatBody('verification smoke check')), 'smoke');
  sleep(0.2);
}
