// SPDX-License-Identifier: Apache-2.0

import * as approval from "./approval-document.js";

export const approvalDocument = Object.freeze({
  grantPayload: approval.grantPayload,
  invocationDigest: approval.invocationDigest,
  encode: approval.encode,
  decode: approval.decode,
  decodeGrant: approval.decodeGrant,
  digest: approval.digest,
  challenge: approval.challenge,
  encodeAnswer: approval.encodeAnswer,
  decodeAnswer: approval.decodeAnswer,
  verifyAnswer: approval.verifyAnswer,
  grantSigningInput: approval.grantSigningInput,
});
export * as effectStatement from "./effect-statement.js";
export type {
  Answer as ApprovalAnswer, AnswerFacts as ApprovalAnswerFacts, Cap as ApprovalCap,
  Challenge as ApprovalChallenge, Context as ApprovalContext, Credential as ApprovalCredential,
  Document as ApprovalDocument, ExpectedAnswer as ExpectedApprovalAnswer, GrantTerms as ApprovalGrantTerms,
} from "./approval-document.js";
export type {
  Expected as ExpectedEffectStatement, Facts as EffectStatementFacts, Statement as EffectStatement,
} from "./effect-statement.js";
export * as hostProjection from "./host-projection.js";
export * as detachedArtifact from "./detached-artifact.js";
export * as permissionAnswer from "./permission-answer.js";
export * as delegation from "./delegation.js";
export * as budgetWindow from "./budget-window.js";
export {
  approvalDocumentV2, base64urlDecode, base64urlEncode, boundsNew, budgetAssertion, checkOfflineChain,
  countOfflineEntries, encodeOfflineAnchoredExport, encodeOfflineConsumptionEntry, evidenceArchive, holderAdmission,
  jsonDecode, offlineGrant, publicKeyThumbprintRaw, queryProjection, requestDigest, sessionBounds, signedResponse,
  strUtf8, toolCallArtifact, utf8Str, v2, v3, verifyOfflineAnchoredExport, verifyStrict,
} from "@bounded-authority-protocol/verifier";

export type { Grant as DelegatedGrant } from "./delegation.js";
export type { SigningInput } from "./signing.js";
export type { Limits } from "./wire.js";
export type { Bounds, Result, Tagged } from "@bounded-authority-protocol/verifier";
