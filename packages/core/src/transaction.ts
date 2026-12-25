/*
 * MIT License (MIT)
 * Copyright (c) 2019 Activeledger
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

import { Connection } from "./connection";
import { ILabelledTransaction } from "./interfaces";
import {
  IBaseTransaction,
  ICryptoProvider,
  IKey,
  ILabelledTransactionOptions,
  ILedgerResponse,
  IOnboardKeyTxOptions,
  IOnboardTx,
} from "./interfaces";

const assertContract = (contract: unknown): void => {
  if (typeof contract !== "string" || contract === "") {
    throw new Error("contract must be a non-empty string");
  }
};

/** An undefined $stream is not written to the transaction, so it is allowed. */
const assertStream = (stream: unknown, owner: string): void => {
  if (stream !== undefined && typeof stream !== "string") {
    throw new Error(`${owner}: $stream must be a string`);
  }
};

/**
 * Handles building, signing, and sending of transactions
 *
 * @export
 * @class TransactionHandler
 */
export class TransactionHandler {
  /**
   * The contract name
   *
   * @private
   * @memberof TransactionHandler
   */
  private contract = "onboard";

  /**
   * The namespace the contract is stored in
   *
   * @private
   * @memberof TransactionHandler
   */
  private namespace = "default";

  constructor(private crypto: ICryptoProvider) {}

  /**
   * Internal use
   * Build a key onboarding transaction
   *
   * @param {IKey} key - The key to onboard
   * @param {string} [contract] - Optional: The contract to run the transaction against
   * @param {string} [namespace] - Optional: The namespace to run the transaction against
   * @returns {Promise<IOnboardTx>} Returns the built transaction
   * @memberof Transaction
   */
  public buildOnboardKeyTx(key: IKey, options?: IOnboardKeyTxOptions): Promise<IOnboardTx> {
    // Options apply to this call only. They used to be written onto the
    // handler, so one custom-contract onboard silently changed every later
    // onboard made with the same TransactionHandler.
    const contract = options?.contract || this.contract;
    const namespace = options?.namespace || this.namespace;

    try {
      assertContract(contract);
    } catch (error) {
      return Promise.reject(error);
    }

    // Build the transaction
    const tx: IOnboardTx = {
      $selfsign: true,
      $sigs: {},
      $tx: {
        $contract: contract,
        $i: {},
        $namespace: namespace,
      },
    };

    // Set the key data
    tx.$tx.$i[key.name] = {
      publicKey: key.key.pub.pkcs8pem,
      type: key.type,
    };

    // Keyed by the $i label explicitly. The ledger looks self-signed
    // signatures up by label, but signTransaction() prefers key.identity, so
    // onboarding a key that already had an identity signed under the wrong
    // name and was rejected with "Self signed signature not found".
    return this.signTransaction<IOnboardTx>(tx, key, key.name);
  }

  /**
   *
   *
   * @param {ILabelledTransactionOptions} options
   * @returns {Promise<IBaseTransaction>}
   * @memberof TransactionHandler
   */
  public labelledTransaction(options: ILabelledTransactionOptions): Promise<IBaseTransaction>;
  /**
   *
   *
   * @param {IKey} key
   * @param {string} namespace
   * @param {string} contract
   * @param {string} inputLabel
   * @param {{}} inputData
   * @param {string} [entry]
   * @param {{}} [outputs]
   * @param {{}} [readonly]
   * @param {boolean} [selfsign]
   * @returns {Promise<ILabelledTransaction>}
   * @memberof TransactionHandler
   */
  public labelledTransaction(
    key: IKey,
    namespace: string,
    contract: string,
    inputLabel: string,
    inputData: {},
    stream: string,
    entry?: string,
    outputs?: {},
    readonly?: {},
    selfsign?: boolean,
  ): Promise<ILabelledTransaction>;
  public labelledTransaction(
    keyOrOptions: IKey | ILabelledTransactionOptions,
    namespace?: string,
    contract?: string,
    inputLabel?: string,
    inputData?: {},
    stream?: string,
    entry?: string,
    outputs?: {},
    readonly?: {},
    selfsign?: boolean,
  ): Promise<ILabelledTransaction> {
    const generateOptions = (): ILabelledTransactionOptions => {
      return {
        contract: contract as string,
        entry: entry ? entry : undefined,
        inputData: inputData as {},
        inputLabel: inputLabel as string,
        key: keyOrOptions as IKey,
        namespace: namespace as string,
        outputs: outputs ? outputs : undefined,
        readonly: readonly ? readonly : undefined,
        selfsign: selfsign ? selfsign : undefined,
        stream: stream as string,
      };
    };

    // If key or options is a key (has .type field)
    const options: ILabelledTransactionOptions = (keyOrOptions as IKey).type
      ? generateOptions()
      : (keyOrOptions as ILabelledTransactionOptions);

    if (options.key.identity) {
      try {
        assertContract(options.contract);
        assertStream(options.stream, `$i "${options.inputLabel}"`);
        for (const [label, output] of Object.entries<any>(options.outputs || {})) {
          assertStream(output?.$stream, `$o "${label}"`);
        }
      } catch (error) {
        return Promise.reject(error);
      }

      // A self-signed input needs its own publicKey/type carried in the
      // $i entry itself (packages/protocol/src/protocol/process.ts's
      // self-signed branch: `this.shared.signatureCheck(input.publicKey,
      // signature, input.type)`, verified directly against that file,
      // not assumed) - there's no existing stream to fetch an authority
      // from yet, unlike the normal (non-self-signed) path. Mirrors what
      // buildOnboardKeyTx() already does correctly for the onboard case.
      const inputData = { ...options.inputData, $stream: options.stream } as { $stream: string } & Record<
        string,
        unknown
      >;
      if (options.selfsign) {
        inputData.publicKey = options.key.key.pub.pkcs8pem;
        inputData.type = options.key.type;
      }

      const tx: ILabelledTransaction = {
        $sigs: {},
        $tx: {
          $contract: options.contract,
          $i: {
            [options.inputLabel]: inputData,
          },
          $namespace: options.namespace,
        },
      };

      if (options.entry) {
        tx.$tx.$entry = options.entry;
      }

      if (options.outputs) {
        tx.$tx.$o = options.outputs;
      }

      if (options.readonly) {
        tx.$tx.$r = options.readonly;
      }

      if (options.selfsign) {
        tx.$selfsign = options.selfsign;
      }

      // A self-signed transaction's $sigs must be keyed by the $i INPUT
      // LABEL, not the signer's identity - process.ts's self-signed
      // branch loops `Object.keys($tx.$i)` and looks up
      // `$sigs[thatLabel]` for each one, never the identity/stream id.
      // Confirmed live: without this, a real node rejects with "Self
      // signed signature not found" - signTransaction()'s normal
      // identity-keyed default is correct for every other (non-self-
      // signed, multi-party) transaction shape, just not this one.
      return this.signTransaction<ILabelledTransaction>(
        tx,
        options.key,
        options.selfsign ? options.inputLabel : undefined,
      );
    } else {
      return Promise.reject(new Error("Key must have an identity."));
    }
  }

  /**
   * Sign the provided transaction and add it to the body
   *
   * @template T extends IBaseTransaction
   * @param {(T | string)} txBody - The transaction to sign
   * @param {IKey} key - The key to use to sign
   * @param {string} [selfSignLabel] - For a self-signed transaction, the $tx.$i
   *   label to key $sigs by instead of the signer's identity - see
   *   labelledTransaction()'s own comment for why this differs from the
   *   normal (non-self-signed) case.
   * @returns {(Promise<T | string>)} Returns the transaction with its signature, or if a string txBody is provided the signature is returned
   * @memberof TransactionHandler
   */
  public signTransaction(txBody: string, key: IKey): Promise<string>;
  public signTransaction<T extends IBaseTransaction>(txBody: T, key: IKey, selfSignLabel?: string): Promise<T>;
  public signTransaction<T extends IBaseTransaction>(
    txBody: T | string,
    key: IKey,
    selfSignLabel?: string,
  ): Promise<T | string> {
    return new Promise((resolve, reject) => {
      try {
        // Check the transaction type
        if (typeof txBody === "string") {
          return resolve(this.crypto.sign(txBody, key.key.prv, key.type));
        } else {
          let identifier = key.name;

          if (selfSignLabel) {
            identifier = selfSignLabel;
          } else if (key.identity) {
            identifier = key.identity;
          }

          txBody.$sigs[identifier] = this.crypto.sign(JSON.stringify(txBody.$tx), key.key.prv, key.type);

          return resolve(txBody);
        }
      } catch (err) {
        return reject(err);
      }
    });
  }

  /**
   * Send a transaction to the ledger
   *
   * @param {(T extends IBaseTransaction)} tx - The transaction to send
   * @param {Connection} connection - The connection to send the transaction over
   * @returns {Promise<ILedgerResponse>} Returns the ledger response
   * @memberof Transaction
   */
  public sendTransaction<T extends IBaseTransaction>(tx: T, connection: Connection): Promise<ILedgerResponse> {
    return connection.sendTransaction(tx);
  }
}
