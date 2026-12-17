export class SorsTaliRequestError extends Error {
  constructor(response, data, fallback) {
    super(data?.data?.sorstali_hu === true && data.message ? data.message : fallback);
    this.status = response.status;
  }
}

export function requestErrorMessage(error, fallback) {
  return error instanceof SorsTaliRequestError ? error.message : fallback;
}
