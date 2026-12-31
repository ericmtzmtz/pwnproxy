/**
 * Failure of an API call, carrying the HTTP status the server answered.
 *
 * The status is what lets a page tell "this server does not provide that
 * endpoint" (404) apart from "the request failed" without guessing from the
 * message text. A network failure never reaches this class: the request
 * throws before there is a response, so `failureDetail` reads it as "no
 * answer".
 */
export class ApiRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
  }
}
