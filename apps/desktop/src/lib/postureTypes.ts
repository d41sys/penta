export type ReviewRow = {
  control: string;
  status: "pass" | "fail" | "not assessed";
  evidence: string;
};
